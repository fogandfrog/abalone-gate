# Deploying on Kubernetes

How to run Abalone in a Kubernetes cluster: the pod, its secrets, Redis, the internal listeners, the edge in front of it and the NetworkPolicy around it. Example manifests are in [`deploy/kubernetes/`](../deploy/kubernetes/). The contracts remain the reference for every key: [`configuration.md`](contracts/configuration.md), [`endpoints.md`](contracts/endpoints.md), [`lookup-api.md`](contracts/lookup-api.md). This guide closes follow-up F9 and covers the deployment items of the security requirements ("Edge requirements") and the threat model (P12). For one machine with Docker Compose, see §10.

## 1. The example manifests

| File | Content |
|---|---|
| `namespace.yaml` | Namespace `abalone`, enforcing the `restricted` Pod Security Standard. |
| `serviceaccount.yaml` | Service account without a token and without any role binding. |
| `configmap.yaml` | `abalone.toml`: a wiki behind Abalone, Redis over TLS, `internal_tls` with mutual TLS for the lookup API, cloudflared as the edge. |
| `deployment.yaml` | Two replicas, pod and container security settings, probes, graceful shutdown, resources, the configuration and secret volumes. |
| `service.yaml` | `abalone` (public listener, port 8080) and `abalone-internal` (port 9090: health and metrics; port 9443: `internal_tls`, which alone serves the lookup API and the JWKS, §5). |
| `networkpolicy.yaml` | Ingress and egress for Abalone, and ingress for Redis (§7). |
| `poddisruptionbudget.yaml` | At most one replica down during voluntary disruptions. |

They assume: Redis in the same namespace with the label `app.kubernetes.io/name: redis` and TLS on port 6380; cloudflared in the namespace `cloudflared`; Prometheus in `monitoring`; an OpenTelemetry collector in `observability`, serving OTLP/HTTP over TLS as `otel.example.com` (§8); the wiki in `wiki`, with its own lookup client CA (§5.1). Replace the image digest, host names, the pod CIDR in `trusted_proxies` and the selectors with your own. No Secret object is shipped: §3 creates them. The example configuration was checked with `abalone config validate` against generated test secrets (0 errors).

## 2. Pod settings

For sizing context, see the [staging benchmark against Pomerium](performance.md), including separate PHP and Python verification timings.

- **Security context.** The image runs as UID and GID 65532 with no shell. The pod sets `runAsNonRoot`, `readOnlyRootFilesystem` (Abalone writes no file), `allowPrivilegeEscalation: false`, drops every capability and uses the `RuntimeDefault` seccomp profile. Abalone never calls the Kubernetes API, so no service-account token is mounted (`automountServiceAccountToken: false` on both the service account and the pod), and `enableServiceLinks: false` keeps Kubernetes from adding an environment variable for every Service in the namespace.
- **Image.** Pin the image digest from the GitHub release notes and verify its [release signature](releases.md). Images are at `ghcr.io/fogandfrog/abalone-gate`, from `v0.1.0-beta.13` on; those of earlier betas were deleted in December 2026. A workflow that holds `packages: write` can move version tags and `:latest`.
- **Probes.** Both are on the internal listener, port 9090, as endpoints.md §6 defines them: liveness `GET /healthz` (the process serves requests; never touches the store), readiness `GET /readyz` (200 once configuration and keys are loaded, 503 `keys` or `draining` otherwise). Readiness deliberately ignores Redis: an outage must not remove every replica and take `public` routes down with it; authenticated routes fail closed with 503 on their own, and `abalone_store_up` and `store.unavailable` events report it (§4).
- **Shutdown.** On SIGTERM, readiness turns 503 `draining`, the public listener stops accepting, sends HTTP/2 `GOAWAY`, lets in-flight requests finish for `limits.shutdown_grace` (default 25 s), then closes upgraded connections and streams at the TCP level, without a WebSocket close frame (clients see close code 1006 and reconnect), and exits (configuration.md §2.12). The process exits within `shutdown_grace` plus a fixed cleanup budget of 5 s after the signal (closing what is left, stopping the internal listeners, flushing telemetry). Kubernetes kills the container at `terminationGracePeriodSeconds`, counted from the start of the preStop hook, so it must exceed the preStop sleep plus `shutdown_grace` plus those 5 s, with margin: the example uses 5 + 25 + 5 + 5 = 40 s. The `preStop` sleep gives the edge time to see the endpoint removed before the listener stops accepting; it uses the `sleep` lifecycle action (Kubernetes 1.30 or later), because the image has no shell for an `exec` hook. Raising `shutdown_grace` means raising `terminationGracePeriodSeconds` by the same amount.
- **Rollouts.** `maxUnavailable: 0` and `maxSurge: 1`: a new pod must be ready before an old one stops, so a configuration that fails validation (the process prints every error and exits) leaves the running replicas in place. Abalone reads the configuration and every secret file only at startup (configuration.md §1): after changing the ConfigMap or a Secret, run `kubectl -n abalone rollout restart deployment/abalone`.
- **Replicas.** `session_store.replicas_hint` must equal the Deployment's `replicas`: per-replica limits divide by it (`limits.max_pending_logins`, `lookup.rate_limit_per_second` and the rate of `total` request limits), and it decides whether concurrency limits are counted in memory (1) or together in Redis (above 1; configuration.md §2.18). Never leave it at 1 with several replicas: each would then apply the whole limit on its own. With an autoscaler, set it to the usual replica count. The PodDisruptionBudget allows one replica down at a time, and the topology spread keeps replicas on different nodes where possible.
- **Resources.** Requests 250m CPU and 128 MiB, limits 2 CPUs and 512 MiB, as a starting point. ML-DSA-65 signing costs more CPU than Ed25519, and `limits.max_connections` (default 10,000 per replica) bounds memory under load; adjust from the request-duration metrics and observed memory.

## 3. Secrets

### 3.1 Mounting and file modes

Every secret reaches Abalone as a file under `/run/secrets/abalone`, named by a `*_file` key (configuration.md §1 and §3). Abalone refuses a secret file that is world-readable or group-writable, so the Kubernetes default mode 0644 is refused.

The example mounts one read-only projected volume with `defaultMode: 0400`, and the pod sets `fsGroup: 65532`. The files belong to root; the kubelet gives them the `fsGroup` group and adds group read, so they end up 0440, root:65532, which Abalone accepts and the non-root process can read. Without `fsGroup`, 0400 files owned by root are unreadable by UID 65532. A wrong mode or a missing file shows as a startup error naming the configuration key and the path.

| Secret, key | File under `/run/secrets/abalone` | Configuration key |
|---|---|---|
| `abalone-secrets`, `session-key` | `session-key` | `secrets.session_encryption_key_file` |
| `abalone-secrets`, `sid-key` | `sid-key` | `secrets.sid_key_file` |
| `abalone-secrets`, `log-hash-key` | `log-hash-key` | `secrets.log_hash_key_file` |
| `abalone-secrets`, `redis-password` | `redis-password` | `session_store.redis_password_file` |
| `abalone-secrets`, `redis-ca.pem` | `redis-ca.pem` | `session_store.redis_ca_file` (public; kept here so one volume holds every file) |
| `abalone-secrets`, `logto-client-secret` | `logto-client-secret` | `providers.client_secret_file` |
| `abalone-signing-keys`, `ed25519-2026-12.der` | `keys/ed25519-2026-12.der` | `keys.private_key_file` |
| `abalone-internal-tls`, `tls.crt` | `internal-tls.pem` | `listeners.internal_tls_cert_file` |
| `abalone-internal-tls`, `tls.key` | `internal-tls-key.pem` | `listeners.internal_tls_key_file` |
| ConfigMap `abalone-client-cas`, `wiki.pem` | `wiki-client-ca.pem` | `applications.lookup.client_ca_file` of the wiki: the wiki's own client CA certificate (public, §5.1) |

Every production upstream uses HTTPS and mounts its `upstreams.tls_ca_file`; with mutual TLS it also mounts `tls_client_cert_file` and `tls_client_key_file`. Do not use `allow_plaintext` in a cluster: it is for an application on the same machine as Abalone (§10), and pod traffic crosses nodes. For the example wiki, serve TLS on port 3443 with a certificate for `wiki.wiki.svc`; add its server CA to `abalone-client-cas` under `wiki-upstream.pem` (alongside `wiki.pem`, the lookup client CA). The Deployment mounts it at `/run/secrets/abalone/wiki-upstream-ca.pem`; the egress rule permits 3443. These are separate server/client trust purposes. Signing keys have their own Secret because key rotation changes only that one.

### 3.2 Generating each secret

| Secret | Content | How |
|---|---|---|
| `session_encryption_key`, `sid_key`, `log_hash_key` | Exactly 32 random bytes, raw, or as padded standard base64 (44 characters, no newline); anything else is refused (configuration.md §2.6). One key per purpose, never shared. | `openssl rand -out FILE 32` |
| JWT signing key, `EdDSA` | Ed25519 private key, PKCS#8 v1 DER (identity-jwt.md §8.1), 48 bytes. | `openssl genpkey -algorithm ed25519 -outform DER -out FILE` |
| JWT signing key, `ML-DSA-65` | ML-DSA-65 private key, PKCS#8 DER in the seed-only form (identity-jwt.md §8.1), 54 bytes; other forms are refused. Needs OpenSSL 3.5 or later. | `openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only -outform DER -out FILE` |
| OIDC client secret | Issued by the provider for the client registered with the redirect URI `<auth.origin>/.abalone/oidc/callback/<provider id>`. One trailing newline is ignored. | From the provider's console. |
| Redis password | The ACL user's password (§4). Trailing CR and LF are ignored. | `openssl rand -base64 32 \| tr -d '\n'` |
| Internal TLS key | Server key of `internal_tls`. | cert-manager (§5). |

The two key commands were checked with OpenSSL 3.5.5: both files load in `abalone keys status`. Check the sizes with `wc -c` before creating the Secret.

Generate secrets on a trusted machine in a private directory (preferably a tmpfs), create the Secrets, then delete the files; keep the source of truth in your secret manager, never in git:

```sh
umask 077
dir="$(mktemp -d)"
openssl rand -out "$dir/session-key" 32
openssl rand -out "$dir/sid-key" 32
openssl rand -out "$dir/log-hash-key" 32
openssl rand -base64 32 | tr -d '\n' > "$dir/redis-password"
read -rs secret && printf '%s' "$secret" > "$dir/logto-client-secret" && unset secret  # paste, then Enter
openssl genpkey -algorithm ed25519 -outform DER -out "$dir/ed25519-2026-12.der"
sha256sum < "$dir/redis-password" | cut -d' ' -f1   # for the Redis ACL (§4); prints a hash, not the password

kubectl -n abalone create secret generic abalone-secrets \
  --from-file="$dir/session-key" --from-file="$dir/sid-key" --from-file="$dir/log-hash-key" \
  --from-file="$dir/redis-password" --from-file=redis-ca.pem=/path/to/redis-ca.pem \
  --from-file="$dir/logto-client-secret"
kubectl -n abalone create secret generic abalone-signing-keys \
  --from-file="$dir/ed25519-2026-12.der"
rm -rf "$dir"
```

### 3.3 Rotation and renewal

- **Signing keys**: identity-jwt.md §8.4, one rolling restart per step; `abalone keys status` prints the waiting times. Add the new file to `abalone-signing-keys` and to the volume's `items`.
- **Session encryption key**: put the new key in `session_encryption_key_file` and the old one in `session_encryption_key_previous_file` (configuration.md §2.6), restart, and remove the previous key once the longest session (`auth.session_absolute_timeout`) has passed. `sid_key` and `log_hash_key` have no previous key: replacing one changes, from the restart on, the `sid` values applications see (they look up again) or the session hashes in logs.
- **OIDC client secret and Redis password**: create the new value at the provider or in Redis while the old one still works, update the Secret, restart, then revoke the old value.
- **Certificates**: cert-manager renews the Secret, but Abalone reads it only at startup. Restart the Deployment after each renewal and well before the old certificate expires, for example with a scheduled `rollout restart`, or a controller that restarts on Secret changes.

## 4. Redis

- **ACL user.** Abalone authenticates as a dedicated user (`session_store.redis_username`, password from `redis_password_file`; credentials in `redis_url` are refused). It needs these commands on keys under `key_prefix` only: `GET`, `SET`, `DEL`, `MGET`, `EVAL` (its scripts call `GET`, `SET` and `DEL`, which Redis checks against the same user), `SCAN` (session administration) and `WAIT` (revocation), and, for concurrency limits with several replicas, `TIME`, `ZADD`, `ZCARD`, `ZREM`, `ZREMRANGEBYSCORE` and `PEXPIRE` inside its scripts, plus `SELECT` if `redis_url` names a database other than 0. Store the password as its SHA-256 so it never appears in the ACL file:

  ```
  ACL SETUSER abalone on #<sha256 of the password> resetkeys ~abalone:* resetchannels -@all +get +set +del +mget +eval +scan +wait +time +zadd +zcard +zrem +zremrangebyscore +pexpire
  ```

  `~abalone:*` is `~` followed by `key_prefix` and `*`. After a login and a logout through staging, `ACL LOG` must show no denial for `abalone`. If the client library's connection setup is denied (for example `CLIENT SETINFO`), allow exactly that command and nothing broader.

  The last six commands are new in beta 15. **Add them before several replicas use a concurrency limit** (`ACL SETUSER abalone +time +zadd +zcard +zrem +zremrangebyscore +pexpire`). Without them everything else works, but each replica counts these limits alone and logs `Redis failed: concurrent request limits are counted per replica` with reason `protocol`. Redis 5 or later is needed for them.
- **TLS.** Use `rediss://` with `redis_ca_file`; the host in `redis_url` must be in the server certificate. Abalone presents no client certificate to Redis, so the server must not require one (`tls-auth-clients no` or `optional`); authentication is the ACL user. Disable the plaintext port (`port 0`).
- **One address for the primary.** Abalone connects only to `redis_url`. With replicas, that address must follow the primary after a failover (a Service that selects the current primary, or a managed endpoint).
- **Replicas and `redis_replicas_ack`.** A revocation (logout, back-channel logout, `abalone sessions revoke`) deletes the records, then runs `WAIT redis_replicas_ack` so it returns only once that many replicas have the deletion (ADR 0005); a failover can still lose a revocation in the remaining window (threat model T40, R3). Set `redis_replicas_ack` to the number of replicas that must confirm, at most the number that are normally connected: when fewer confirm, the deletion has happened on the primary but the revocation is reported as a store failure (`store.unavailable`, reason `replication`). `0` disables `WAIT` and is only for a Redis without replicas.
- **Memory.** Use `maxmemory-policy noeviction` and alert on Redis memory: an evicted session silently logs a user out, while a full store shows as errors.
- **Isolation.** A Redis used only by Abalone, reachable only from Abalone (§7). `key_prefix` separates several Abalone deployments sharing one Redis; it is not a security boundary between them.

## 5. Internal listeners and mutual TLS

`listeners.internal` (port 9090, plain HTTP) serves `/healthz`, `/readyz` and `/metrics`, for the kubelet probes and Prometheus. In a release build it serves neither the lookup API nor the JWKS: those paths answer 404 there, because the lookup answer and the keys get their integrity from TLS alone (configuration.md §2.2 and §4 rule 17, lookup-api.md §2; only `[development] allow_insecure`, which release builds refuse, serves them in plain HTTP). `listeners.internal_tls` (port 9443) serves the same health and metrics endpoints over TLS, plus the lookup API and `/jwks.json` for in-cluster verifiers that fetch keys rather than pin them (endpoints.md §6). Applications therefore only ever call port 9443; never open port 9090 to them. Neither listener is routed through the edge; the only edge traffic to port 9090 is the Google Cloud load balancer's health check (§6.4).

`internal_tls` is required as soon as one application sets `lookup.enabled` (configuration.md §4 rule 17). Client certificates are requested but optional on that listener, so verifiers without one can still fetch the JWKS. An application with `require_mtls` must also present a client certificate issued by its own `lookup.client_ca_file`, whose SAN is in `lookup.client_cert_subjects`, compared by type: a URI entry such as a SPIFFE ID with the certificate's URI SANs only, a DNS-name entry with its DNS SANs only (configuration.md §2.9.2). Without one the call is refused with 403 `mtls_required` (lookup-api.md §2), recorded as a `lookup.denied` audit event. Applications call `https://abalone-internal.abalone.svc:9443` and verify the server certificate against Abalone's internal CA (§5.1).

### 5.1 Certificate authorities

Two kinds of certificates meet on `internal_tls`, and each needs an issuer that no other namespace can use (security review H1):

- **Abalone's server certificate.** Applications trust its CA to know they are talking to Abalone. Whoever can obtain a certificate for `abalone-internal.abalone.svc` from that CA and intercept traffic to the Service (through DNS, ARP or a position in the CNI) can answer lookups with any `groups` (threat model T77), and can serve a JWKS of its own keys to verifiers that fetch keys, which forges identities for them. That CA must issue Abalone's name to Abalone only.
- **Each application's client certificates.** Abalone verifies a client certificate against the `client_ca_file` of the application the token names, so a CA per application keeps any other workload from presenting that application's identity, whatever SAN it asks for.

One cluster-wide `ClusterIssuer` for both does not give that: by default cert-manager approves every request, and any namespace allowed to create a `Certificate` can ask a `ClusterIssuer` for any name, Abalone's included. A namespaced `Issuer` signs only requests from its own namespace, so its CA is as safe as that namespace's RBAC. In Abalone's namespace, a CA of its own (cert-manager's bootstrap of a CA issuer) and the server certificate:

```yaml
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: selfsigned
  namespace: abalone
spec:
  selfSigned: {}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: abalone-internal-ca
  namespace: abalone
spec:
  isCA: true
  commonName: abalone-internal-ca
  secretName: abalone-internal-ca
  duration: 26280h # 3 years: a new CA must reach every application first
  issuerRef:
    kind: Issuer
    name: selfsigned
  privateKey:
    algorithm: ECDSA
    size: 256
---
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: abalone-internal-ca
  namespace: abalone
spec:
  ca:
    secretName: abalone-internal-ca
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: abalone-internal-tls
  namespace: abalone
spec:
  secretName: abalone-internal-tls
  issuerRef:
    kind: Issuer
    name: abalone-internal-ca
  dnsNames:
    - abalone-internal.abalone.svc
    - abalone-internal.abalone.svc.cluster.local
  usages:
    - server auth
  privateKey:
    algorithm: ECDSA
    size: 256
    rotationPolicy: Always
```

Give each application the CA certificate, `ca.crt` of the Secret `abalone-internal-ca` (public; never copy `tls.key`), for example as a ConfigMap in its namespace or through trust-manager. Applications trust only that CA for calls to Abalone, never a cluster-wide CA or a public root store (lookup-api.md §2, docs/verifying-abalone-tokens.md).

In each application's namespace, the same bootstrap gives the application a client CA of its own. For the wiki: an `Issuer` `selfsigned`, a CA `Certificate` `wiki-lookup-ca` (`isCA: true`, `secretName: wiki-lookup-ca`), an `Issuer` `wiki-lookup-ca` with `ca.secretName: wiki-lookup-ca`, and the client certificate:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: wiki-lookup-client
  namespace: wiki
spec:
  secretName: wiki-lookup-client
  issuerRef:
    kind: Issuer
    name: wiki-lookup-ca
  uris:
    - spiffe://cluster.local/ns/wiki/sa/wiki
  usages:
    - client auth
  privateKey:
    algorithm: ECDSA
    size: 256
    rotationPolicy: Always
```

Copy that CA's `ca.crt` into the ConfigMap `abalone-client-cas` in Abalone's namespace under the key `wiki.pem` (`kubectl -n wiki get secret wiki-lookup-ca -o jsonpath='{.data.ca\.crt}' | base64 -d > wiki.pem`, then `kubectl -n abalone create configmap abalone-client-cas --from-file=wiki.pem --from-file=wiki-upstream.pem`); the Deployment mounts it as the wiki's `client_ca_file`. The URI SAN is the value listed in `client_cert_subjects`. A renewed CA certificate must reach everyone who trusts it before the old one expires: give CA certificates a long `duration` and renew them like a key rotation, with both certificates trusted during the overlap.

**What Abalone checks.** Every lookup needs a valid token for the application, verified with no `exp` leeway (lookup-api.md §2); the client certificate is checked against the `client_ca_file` of the application the token's `aud` names, not against any configured CA, and its SANs against that application's `client_cert_subjects`, each by type, exactly; a certificate from a CA that no application lists fails the handshake. Abalone cannot see who may obtain certificates from those CAs, nor which CA an application trusts for Abalone's name.

**What the cluster must guarantee.**

- Only Abalone's operators can create `Certificate` and `CertificateRequest` objects or read Secrets in Abalone's namespace; likewise in each application's namespace, which, for Abalone, is that application.
- No `ClusterIssuer` signs with these CA keys, and no other CA that applications trust for calls to Abalone issues `abalone-internal.abalone.svc`.
- cert-manager can sign with every issuer and read every Secret: it belongs to the trusted base, with the cluster administrators.
- Where one `ClusterIssuer` must serve every namespace, install cert-manager's approver-policy, disable cert-manager's default approver, and write `CertificateRequestPolicy` objects that allow Abalone's DNS names with `server auth` only to requests from Abalone's namespace, and each application's URI SAN with `client auth` only to requests from its own namespace. Server and client certificates then share one CA, and `client_cert_subjects` is the only separation between applications on Abalone's side.

**Prefer pinned keys.** A verifier that pins Abalone's signing keys (docs/verifying-abalone-tokens.md) does not depend on the internal CA for identity; one that fetches `/jwks.json` from `internal_tls` trusts whoever holds a certificate for Abalone's name. The lookup answer always depends on it (T77).

## 6. Edge

### 6.1 Requirements

Abalone relies on three properties of the load balancer or tunnel in front of it (security-requirements.md, "Edge requirements"), each verified per edge:

1. Bare-LF line endings and requests carrying both `Content-Length` and `Transfer-Encoding` are rejected or normalised before they reach Abalone, or the edge speaks HTTP/2 to Abalone, which removes HTTP/1 framing from that hop (threat model T71). hyper accepts a bare LF as a line end; an edge that does not could disagree with Abalone on where a request ends. Check with §6.5.
2. The edge's keep-alive to Abalone is shorter than `limits.idle_timeout`; otherwise the edge reuses connections Abalone has closed and answers 502 (§6.2).
3. No edge cache rule overrides `Cache-Control` on hosts with `browser` routes (§6.6).

### 6.2 Keep-alive per edge

| Edge | Edge keep-alive to Abalone | `limits.idle_timeout` |
|---|---|---|
| cloudflared | `originRequest.keepAliveTimeout`, default `1m30s` | The default `"120s"`. If you raise `keepAliveTimeout`, keep `idle_timeout` above it. |
| Google Cloud Application Load Balancer | 600 s, not configurable | `"620s"`, the backend value Google recommends. |

A longer `idle_timeout` also keeps idle client connections open longer and lets a streaming response pause longer between bytes; check `limits.max_connections` against it.

### 6.3 cloudflared

- Ingress rule per host, all to the public Service: `service: http://abalone.abalone.svc:8080`. Do not set `httpHostHeader`: Abalone routes on the `Host` the browser sent.
- `trusted_proxies.cidrs` holds the cloudflared pods' addresses and `client_ip_header = "cf-connecting-ip"`. Any pod inside those CIDRs could claim any client address (threat model P13, T5); the NetworkPolicy lets only cloudflared reach port 8080, which keeps the believed peers to cloudflared.
- **No HTTP/2 to Abalone.** cloudflared's `http2Origin` requires an HTTPS origin ("HTTP/2 to the origin requires HTTPS"), and Abalone's public listener is plain HTTP with h2c (configuration.md §2.2, ADR 0002). With cloudflared the hop to Abalone is therefore HTTP/1.1, and requirement 1 rests on cloudflared rejecting or normalising the requests of §6.5. cloudflared rebuilds each request with Go's HTTP client, which refuses header values containing a line break and writes a single framing header, so the checks are expected to pass; the test is what counts.

### 6.4 Google Cloud load balancer

- **Backend protocol.** The global and regional external Application Load Balancers accept the backend protocol H2C (cleartext HTTP/2; not the classic load balancer), which Abalone's public listener speaks. With the GKE Gateway, set `appProtocol: kubernetes.io/h2c` on the Service port. That removes HTTP/1 framing from the hop to Abalone; check it with `gcloud compute backend-services describe <backend> --global --format='value(protocol)'` (expect `H2C`). Exception: Abalone accepts WebSocket upgrades only over HTTP/1.1 (routing.md §6.4), so a deployment with `allow_upgrade` routes keeps the HTTP backend protocol and relies on §6.5.
- **Container-native load balancing** (network endpoint groups): the load balancer connects to pod addresses directly, from `130.211.0.0/22` and `35.191.0.0/16`, which the NetworkPolicy can then match. Instance-group backends reach pods through node ports, and the source address no longer identifies the edge.
- **Trusted proxies.** `cidrs = ["130.211.0.0/22", "35.191.0.0/16"]`, `skip_cidrs` = the forwarding rule's address as a `/32` (it appears in `X-Forwarded-For` but never as a TCP peer), `client_ip_header = "x-forwarded-for"` (the default) and the default `proto_header`.
- **Keep-alive.** `limits.idle_timeout = "620s"` (§6.2).
- **Health check.** `GET /readyz` on port 9090 (GKE: a `HealthCheckPolicy` for the Gateway, a `BackendConfig` for Ingress). A health check on the public listener comes from a trusted range without `X-Forwarded-Proto` and gets 400 (routing.md §7).
- **Backend service timeout** (default 30 s) bounds each request and each WebSocket connection: raise it to the longest `request_timeout` (default 300 s) or `stream_max_duration` your routes need.
- **NetworkPolicy.** Replace the cloudflared ingress rule with:

  ```yaml
  - from:
      - ipBlock:
          cidr: 130.211.0.0/22
      - ipBlock:
          cidr: 35.191.0.0/16
    ports:
      - port: 8080
        protocol: TCP
      - port: 9090 # health checks of /readyz
        protocol: TCP
  ```

  Only Google's proxies and health checkers use these ranges, and the proxies send traffic only to the backend port. Port 9090 serves health and metrics only, never the lookup API or the JWKS (§5).

### 6.5 Bare-LF and CL+TE checks

Run these for every edge before production, and again when the edge software or its configuration changes. They test the edge, which Abalone cannot see, so the target is a recorder that keeps the exact bytes the edge forwards:

1. Create a namespace `edge-check` with a pod that runs `socat -u TCP-LISTEN:8080,fork,reuseaddr OPEN:/tmp/capture,creat,append` (any image that ships socat, pinned by digest), and a Service `recorder` for it.
2. Point a test host at it through the same edge and settings as production: a cloudflared ingress rule `hostname: edge-test.example.com` with `service: http://recorder.edge-check.svc:8080`, or a host rule on the same load balancer to a backend service with the production settings. The recorder never answers, so the client sees the edge's timeout or 502; the capture is what matters.
3. Send the four probes through the edge:

   ```sh
   edge=edge-test.example.com
   send() { timeout 20 openssl s_client -quiet -connect "$edge:443" -servername "$edge" 2>/dev/null; }
   body='0\r\n\r\nGET /edge-check-smuggled HTTP/1.1\r\nHost: edge-test.example.com\r\n\r\n'  # 71 bytes

   # 1. A bare LF inside the head
   printf 'GET /edge-check/lf HTTP/1.1\r\nHost: %s\r\nX-Probe: a\nX-Split: b\r\n\r\n' "$edge" | send
   # 2. Bare LF as every line end
   printf 'GET /edge-check/lf-only HTTP/1.1\nHost: %s\n\n' "$edge" | send
   # 3. Content-Length and Transfer-Encoding together
   printf "POST /edge-check/cl-te HTTP/1.1\r\nHost: %s\r\nContent-Length: 71\r\nTransfer-Encoding: chunked\r\n\r\n$body" "$edge" | send
   # 4. Transfer-Encoding behind a bare LF
   printf "POST /edge-check/lf-te HTTP/1.1\r\nHost: %s\r\nContent-Length: 71\r\nX-Probe: a\nTransfer-Encoding: chunked\r\n\r\n$body" "$edge" | send
   ```

   With another host name, recount the body (`printf "$body" | wc -c`) and change `Content-Length`.
4. Read the capture: `kubectl -n edge-check exec <recorder pod> -- cat /tmp/capture > capture.bin`, then `od -c capture.bin` or `grep -n -v $'\r$' capture.bin` (lines that do not end in CR).

Each probe passes if the edge refused it (a 4xx from the edge, nothing in the capture), or if every request the edge forwarded for it has a head whose lines all end in CRLF and carries at most one of `Content-Length` and `Transfer-Encoding`. A forwarded head with a bare LF, or with both framing headers, fails: that edge is not supported until it is configured to refuse them or to use HTTP/2 to Abalone. With an H2C backend the capture is binary HTTP/2 and the protocol check of §6.4 replaces probes 1 to 4 for that backend. Record the date, the edge and its version, the result of each probe and the captured heads with the deployment's operations records, then delete the namespace and the test host.

### 6.6 CDN and cache rules

On hosts with `browser` routes, Abalone rewrites `Cache-Control` so that shared caches do not store authenticated responses, and removes `CDN-Cache-Control`, `Cloudflare-CDN-Cache-Control`, `Surrogate-Control` and `Surrogate-Key` (routing.md §6.3 step 4). An edge rule that overrides the origin's caching headers defeats that and can serve one user's page to another (threat model T16).

- **Cloudflare.** On these hosts, no Cache Rule or Page Rule that makes responses eligible for caching while ignoring the origin's `Cache-Control` (Edge TTL "ignore cache-control header", or "Cache Everything" with an Edge Cache TTL), and Browser Cache TTL left to respect existing headers.
- **Google Cloud CDN.** On backends serving these hosts, Cloud CDN off or cache mode `USE_ORIGIN_HEADERS`; never `FORCE_CACHE_ALL`, which caches responses marked `private` or `no-store`.
- **Path-scoped rules.** Do not scope a cache override by path on a host with `browser` routes: the edge's path matching is not Abalone's canonicalisation (routing.md §1.3), so a rule meant for a `public` prefix can match an authenticated path. Serve cacheable static assets from a host without `browser` routes.
- Routes with `cache_control = "upstream"` pass the upstream's headers unchanged; `config validate` lists them for review.

### 6.7 Traefik on a shared pod subnet

For a single Traefik hop that terminates HTTPS and connects to port 8080 over HTTP, replace the entire `[trusted_proxies]` section in the ConfigMap. Use the smallest subnet covering the proxy pods. In this example both Traefik and the verifier run in `10.42.0.0/24`.

```toml
[trusted_proxies]
peer_cidrs = ["10.42.0.0/24"]
cidrs = []
skip_cidrs = []
client_ip_header = "x-forwarded-for"
```

Restrict direct access **before** trusting a shared subnet. Any pod allowed to connect from that subnet can supply forwarding headers. Replace the public listener ingress rule in `deploy/kubernetes/networkpolicy.yaml` with the following entry, adapting both selectors to your deployment. Check that no other policy allows broader access.

```yaml
- from:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: traefik
      podSelector:
        matchLabels:
          app.kubernetes.io/name: traefik
  ports:
    - protocol: TCP
      port: 8080
```

Require the edge to set `X-Forwarded-Proto` from the actual scheme and overwrite `X-Forwarded-For` or append the observed client address as the last entry. With peer `10.42.0.10` and client `10.42.0.20`, the rightmost address remains eligible even though it shares the proxy subnet. Leaving that subnet in `cidrs` would still skip the client.

From the verifier pod, check that `https://auth.example.com/.abalone/jwks.json` through Traefik returns 200 and a key set, and that a direct connection to the public listener is blocked. Use the existing HTTPS origin and certificate. Internal TLS and upstream TLS requirements remain unchanged.

## 7. NetworkPolicy

### 7.1 Flows

The policy selects the Abalone pods for both directions, so everything not listed is denied (threat model P12). It needs a CNI that enforces NetworkPolicy (on GKE: Dataplane V2 or network policy enforcement); otherwise it is accepted and ignored, which the checks in §7.2 detect.

| Direction | Peer | Port | Why |
|---|---|---|---|
| In | The edge: cloudflared pods (or the Google ranges of §6.4) | 8080 | Public listener. |
| In | Prometheus | 9090 | `/metrics`. Never applications: port 9090 serves neither the lookup API nor the JWKS outside development (§5). |
| In | Applications using the lookup API, with or without mutual TLS, or fetching the JWKS | 9443 | `internal_tls`, one rule per application namespace. |
| Out | Cluster DNS | 53 UDP and TCP | Name resolution. With NodeLocal DNSCache, add its address on port 53 (for example `169.254.20.10/32`). |
| Out | Redis | 6380 | Session store. |
| Out | Each upstream | Its pod port | One rule per `[[upstreams]]` entry. |
| Out | OpenTelemetry collector | 4318 | OTLP/HTTP over TLS (§8), only if `OTEL_EXPORTER_OTLP_ENDPOINT` is set. |
| Out | Sentry or GlitchTip | Its port | Error reports, only if `[telemetry.error_reporting]` is set (§8). A public one on port 443 needs no rule of its own; `networkpolicy.yaml` has none. |
| Out | Public IPv4 addresses | 443 | Identity providers (discovery, JWKS, token, userinfo) and profile pictures. Private, shared, loopback, link-local (including the cloud metadata server) and multicast ranges are excluded. |

A second policy lets Redis accept connections only from Abalone and from the other Redis pods (replication, failover).

**An upstream is never Abalone itself.** No `[[upstreams]] url` may name Abalone's Services (`abalone`, `abalone-internal`), a pod address of Abalone, `localhost` or any loopback address. Traffic to the pod's own loopback interface is not subject to the NetworkPolicy, so a route to the internal listener would publish `/metrics` to the internet, and a route to the public listener would loop. Validation rule 22 refuses loopback, link-local and unspecified addresses however they are written as IP literals or numbers, and the listeners' own addresses, but it does not resolve names, and with the listeners bound to `0.0.0.0`, as in the example, it cannot know the pod's address (configuration.md §4 rule 22, wave C review S3). Check every upstream URL in review.

Narrowing further:

- NetworkPolicy cannot name hosts. If your CNI supports host-name egress rules (for example Cilium's `toFQDNs`), replace the public-address rule with the providers' `endpoint_hosts` and `picture_hosts`; Abalone already refuses any other host (endpoints.md §3.3), and the policy adds a second layer.
- A provider inside the cluster (`allow_private_addresses = true`) needs its own egress rule to its namespace and port.
- Kubelet probes come from the node; most implementations allow node-to-pod traffic, but if yours does not, allow the node addresses to port 9090.
- Dual-stack clusters need IPv6 rules of the same shape.
- Where the Kubernetes API server has a public address (some managed clusters), the public-address rule also reaches it on 443. Abalone holds no service-account token, so such a request would be anonymous; a host-name rule removes the path.

### 7.2 Verifying the policy

Run these after every change to the policy or the CNI, in staging with the production policies. Use a small image with `curl`, pinned by digest (`$CURL_IMAGE` below).

Ingress refused from a namespace that is not allowed (each command must report "Connection timed out"):

```sh
kubectl -n default run np-check --rm --attach --restart=Never --image="$CURL_IMAGE" -- \
  curl -sS --connect-timeout 5 -o /dev/null http://abalone.abalone.svc:8080/
kubectl -n default run np-check --rm --attach --restart=Never --image="$CURL_IMAGE" -- \
  curl -sS --connect-timeout 5 -o /dev/null http://abalone-internal.abalone.svc:9090/metrics
kubectl -n default run np-check --rm --attach --restart=Never --image="$CURL_IMAGE" -- \
  curl -sS --connect-timeout 5 -o /dev/null -k https://abalone-internal.abalone.svc:9443/jwks.json
```

Redis refused to any pod other than Abalone, even in the same namespace (the pod's label differs from Abalone's); it must report "Connection timed out", while an allowed connection ends without an error:

```sh
kubectl -n abalone run np-check --rm --attach --restart=Never --image="$CURL_IMAGE" \
  --overrides='{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":65532,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"np-check","image":"'"$CURL_IMAGE"'","args":["curl","-sS","--connect-timeout","5","telnet://redis.abalone.svc:6380"],"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}'
```

(The overrides satisfy the namespace's restricted Pod Security Standard.) Never give a test pod Abalone's or cloudflared's labels: the Services would send it traffic, and a ReplicaSet with a matching selector adopts it.

Egress from Abalone's own network namespace, through an ephemeral container (it shares the pod's network and policy):

```sh
kubectl -n abalone debug -it <abalone pod> --image="$CURL_IMAGE" --profile=restricted -- sh
# inside (the image needs sh and curl):
curl -sS --connect-timeout 5 -o /dev/null http://169.254.169.254/      # must time out (metadata server)
curl -sS --connect-timeout 5 -o /dev/null http://example.com/           # must time out (port 80)
curl -sS --connect-timeout 5 -o /dev/null https://logto.example.com/oidc/.well-known/openid-configuration  # must succeed
```

An ephemeral container stays in the pod spec until the pod is replaced: run `kubectl -n abalone rollout restart deployment/abalone` afterwards.

The allowed paths are verified by normal operation: a sign-in through the edge, Prometheus showing the targets up, an application's lookup call and JWKS fetch succeeding, and `abalone_store_up` at 1.

## 8. Telemetry

- **Audit and logs** go to stdout, the complete audit record (ADR 0013); collect container logs with the cluster's log pipeline. `ABALONE_LOG` overrides the operational log level of Abalone's own crates.
- **OTLP** is off unless `OTEL_EXPORTER_OTLP_ENDPOINT` is set; traces and logs go over OTLP/HTTP (protobuf) to `<endpoint>/v1/traces` and `<endpoint>/v1/logs`, configured only through the standard `OTEL_*` variables (configuration.md §1). Records are dropped when the collector is slow or refuses them (`abalone_otlp_dropped_total`); requests are never slowed.
- **OTLP over TLS.** Use an `https://` endpoint (security review N3): logs and audit events carry user identifiers (Abalone's `sub` and the provider's subject), session hashes, client addresses, routes and refusal reasons, which must not cross the cluster network in clear. Abalone verifies the collector's certificate against the Mozilla root set built into the binary (configuration.md §2.13); it does not read `OTEL_EXPORTER_OTLP_CERTIFICATE`, so a collector certificate from an internal CA is refused. The collector therefore needs a certificate from a public CA for a name in your domain (for example from a cert-manager ACME issuer with a DNS-01 solver), and that name must resolve, from Abalone's pods, to the collector's Service, so the traffic stays in the cluster under the egress rule of §7.1. The example uses `https://otel.example.com:4318`. Abalone refuses to start with a plain `http://` endpoint unless its host is loopback (`localhost`, `127.0.0.0/8`, `[::1]`), that is a collector container in Abalone's own pod (security review 2026-12-11): a service mesh or a node-local agent is not enough, since Abalone cannot tell that one is there.
- **Internal errors** (panics and failed internal checks, audit-events.md §8) are logged at level `error`: alert on `abalone_internal_errors_total`. To get them as issues in Sentry or GlitchTip, store the project's DSN in `abalone-secrets`, mount it with the other secrets (§3.1) and set `[telemetry.error_reporting] dsn_file` (configuration.md §2.13). The server needs a publicly trusted certificate, as the OTLP collector does. If it runs in the cluster, add an egress rule for it (§7.1).
- **Replica name.** Audit events carry the pod name in `replica`, from `HOSTNAME`, which Kubernetes sets.
- **Metrics** on `/metrics` (port 9090), OpenMetrics, every name prefixed `abalone_`; label values come only from configuration and fixed sets.

## 9. Before going live

- [ ] Image pinned by digest, signature checked using the [release verification instructions](releases.md).
- [ ] `abalone config validate --online` passes with the production configuration and secrets, run in the pod (`kubectl exec`) so that discovery is fetched through the pod's egress, and each provider's `endpoint_hosts` pinned to the hosts it prints as in use.
- [ ] `replicas_hint` equals `replicas`; `terminationGracePeriodSeconds` exceeds the preStop sleep plus `shutdown_grace` plus 5 s.
- [ ] New request limits first run with `action = "observe"`: `abalone_request_limited_total` shows what they would refuse. `client_ip` limits need the real client address, so check `trusted_proxies` first; users behind one office or carrier address share a budget.
- [ ] Every secret generated as in §3.2, mounted with mode 0400 and `fsGroup`; none in git.
- [ ] Redis ACL user, TLS, `redis_replicas_ack` matching the replicas; `ACL LOG` clean after a login and logout.
- [ ] `limits.idle_timeout` above the edge's keep-alive (§6.2).
- [ ] Edge checks of §6.5 passed and recorded, or the H2C backend protocol confirmed.
- [ ] No cache override rule on hosts with `browser` routes (§6.6).
- [ ] NetworkPolicy enforced and verified (§7.2).
- [ ] Internal TLS certificates issued: Abalone's server certificate from its own namespaced issuer, each application's client certificates from its own CA, applications trusting only Abalone's CA (§5.1); applications calling port 9443 with client certificates; a restart scheduled after renewals.
- [ ] No upstream names Abalone's Services, a pod address or a loopback address (§7.1).
- [ ] OTLP endpoint over `https://` with a publicly trusted collector certificate, or `http://` to a collector in the same pod (§8).

Sources for the edge values:

- Cloudflare, [origin parameters](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/cloudflared-parameters/origin-parameters/) (`keepAliveTimeout` default `1m30s`; `http2Origin`: "HTTP/2 to the origin requires HTTPS").
- Google Cloud, [request distribution for external Application Load Balancers](https://docs.cloud.google.com/load-balancing/docs/https/request-distribution) (backend keep-alive 600 s, fixed) and [troubleshooting](https://docs.cloud.google.com/load-balancing/docs/https/troubleshooting-ext-https-lbs) (backend keep-alive above the load balancer's, 620 s).
- Google Cloud, [External Application Load Balancer overview](https://docs.cloud.google.com/load-balancing/docs/https) (backend protocols HTTP, HTTPS, HTTP/2 and H2C; "H2C isn't supported for classic Application Load Balancers"; proxy and health-check ranges `130.211.0.0/22` and `35.191.0.0/16`).
- Kubernetes Gateway API, [backend protocol](https://gateway-api.sigs.k8s.io/guides/backend-protocol/) (`appProtocol: kubernetes.io/h2c`), and GKE, [configure Gateway resources using policies](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/configure-gateway-resources) (`HealthCheckPolicy`).
- OpenSSL, [EVP_PKEY-ML-DSA](https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-DSA/) (`ml-dsa.output_formats`).

## 10. One machine with Docker Compose

[`deploy/compose/`](../deploy/compose/) runs cloudflared, Abalone and one application as containers on one machine, without Kubernetes, Redis or a certificate for the application. `compose.yaml` holds the containers and networks, `abalone.toml` the configuration, which the test suite validates.

### 10.1 Plain HTTP to the application

The example sets `allow_plaintext = true` on the upstream (configuration.md §2.10, ADR 0002), so Abalone reaches the application over plain HTTP.

- **You are responsible for keeping that traffic on the machine.** Abalone refuses to connect to an address that is not private, but it cannot tell whether a private address is on the same machine. An overlay network, a VPN, a routed subnet or another host on the LAN also has private addresses. Between machines, use `https://` with `tls_ca_file`.
- **Whoever can listen on that network reads everything**, including the passwords and tokens users send to the application, and can change the answers. Put only Abalone and the application on it.
- **`browser` routes are refused** on such an upstream, because the signed assertion would cross unencrypted (threat model T46). Applications with their own login use `upstream-auth`, sites without one use `public`. An application behind Abalone's login needs an `https://` upstream.
- **Use a host of its own.** If a host also carries `browser` routes, whoever controls the plain connection can run a script on that host.
- **Use the container's name**, as in `http://app:3000`. `localhost` and loopback addresses stay refused (rule 22): inside Abalone's container they are Abalone itself. Never name Abalone's own container either: rule 22 does not resolve names, and Abalone's address is private too.
- `abalone config validate` lists every plaintext upstream, and `abalone explain` shows `transport: PLAIN HTTP, not encrypted`.
- When the address is refused, clients get a 502 and the log has a warning, `upstream connection refused: allow_plaintext accepts private addresses only`, with the upstream and the address. The usual causes are a name that resolves to a public address, and a Docker address pool outside the private ranges, such as `100.64.0.0/10`.

### 10.2 Preparing the machine

1. Create the tunnel in the Cloudflare dashboard. Add a public hostname for `app.example.com` with the service `http://abalone:8080`, and leave its HTTP Host Header setting empty (§6.3).
2. In `deploy/compose/`, write the secret files. File secrets keep their owner and mode from the host, and Abalone refuses a file that others can read (§3.1). Both Abalone and cloudflared run as UID 65532:

   ```sh
   umask 077
   mkdir secrets
   openssl rand -out secrets/session-key 32
   openssl rand -out secrets/sid-key 32
   openssl rand -out secrets/log-hash-key 32
   read -rs token && printf '%s' "$token" > secrets/tunnel-token && unset token  # paste, then Enter
   chmod 0400 secrets/*
   sudo chown 65532:65532 secrets/*
   chmod 0644 abalone.toml
   ```

3. Replace Abalone's image digest with that of a release from `v0.1.0-beta.15` on, verified as in §2. Replace the `app` service, its port and the host name with your own.
4. Check the configuration, then start (once Abalone runs, check a change with `docker compose exec abalone abalone config validate`):

   ```sh
   docker compose run --rm --no-deps abalone config validate
   docker compose up -d
   docker compose ps
   ```

### 10.3 Networks

| Network | Members | Purpose |
|---|---|---|
| `egress` | cloudflared | The only network with a route to the internet. |
| `edge` (internal) | cloudflared, Abalone | Abalone's public listener. |
| `app` (internal) | Abalone, the application | The plain HTTP connection. |
| `health` (internal) | Abalone, the health check | Abalone's internal listener. |

- **No port is published**, so the tunnel is the only way in from outside. Processes on the machine itself can still reach container addresses, so run nothing else on it that you do not trust.
- **Each listener has one address.** The application shares a network with Abalone, so listeners on `0.0.0.0` would let it call the public listener without passing the tunnel, and read `/metrics`. The fixed addresses in `compose.yaml` and `abalone.toml` must match. If one of these subnets is taken on your machine, change both files.
- **Abalone has no way out.** Without providers it needs none. Before adding `browser` routes, give it a network that reaches the identity provider.
- **An application that needs the internet or a database** gets another network for that, never `edge` or `health`.
- **Client addresses.** `peer_cidrs` holds only cloudflared's fixed address, with `client_ip_header = "cf-connecting-ip"`. From any other peer Abalone ignores forwarding headers.

### 10.4 Health, sessions and updates

- **Health check.** Abalone's image has no shell, no HTTP client and no health command, so a Compose health check cannot run inside it. The small `abalone-health` container asks `GET /readyz` on the internal listener instead. cloudflared starts only once it is healthy, and `docker compose ps` shows its state. Compose does not restart a container for being unhealthy; `restart: unless-stopped` covers a process that exits.
- **Sessions** use `backend = "memory"` with `replicas_hint = 1`: a restart ends every session, and a second Abalone container is not possible (rule 14). It matters only once there are `browser` routes.
- **Updates.** Replace the digests and run `docker compose up -d`. Requests fail for the seconds Abalone takes to restart. After a change to `abalone.toml` or a secret, run `docker compose restart abalone`.
- **Logs.** Audit events go to the container's stdout (§8). Docker keeps them without a size limit by default: ship or rotate them.
