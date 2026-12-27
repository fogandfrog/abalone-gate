"""Offline integration and repeatable eight-worker measurements. Never print profiles."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from base64 import urlsafe_b64decode
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import socket as sockets
import json
import os
from pathlib import Path
import resource
import ssl
import subprocess
import threading
import time

from client import verify

env = os.environ
binary = env["BIN"]
valid = Path("valid").read_bytes()
maximum = Path("maximum").read_bytes()
expired = Path("expired").read_bytes()
socket = "test.sock"


def cli(token=valid, expected=0):
    p = subprocess.run([binary, "verify"], input=token, capture_output=True, timeout=7)
    assert p.returncode == expected, (p.returncode, expected)
    assert not p.stderr and token not in p.stdout
    return json.loads(p.stdout)


@contextmanager
def serve(command=None, settings=None):
    process = subprocess.Popen([*(command or [binary]), "serve", "--socket", socket],
                               env=settings)
    try:
        for _ in range(200):
            assert process.poll() is None
            if Path(socket).is_socket():
                try:
                    verify(valid, path=socket)
                    break
                except (ConnectionRefusedError, FileNotFoundError):
                    pass
            time.sleep(.01)
        else:
            raise RuntimeError("startup")
        yield process
    finally:
        if process.poll() is None:
            process.terminate()
            assert process.wait(timeout=8) == 0


def batch(fn, n=32):
    with ThreadPoolExecutor(8) as workers:
        return list(workers.map(fn, range(n)))


def cpu_seconds(process):
    if process:
        stat = Path(f"/proc/{process.pid}/stat").read_text().split()
        return (int(stat[13]) + int(stat[14])) / os.sysconf("SC_CLK_TCK")
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return r.ru_utime + r.ru_stime


def bench(label, fn, process=None, n=128):
    def timed(i):
        t = time.perf_counter()
        fn(i)
        return (time.perf_counter() - t) * 1000
    cpu = cpu_seconds(process)
    start = time.perf_counter()
    ms = sorted(batch(timed, n))
    elapsed = time.perf_counter() - start
    end = cpu_seconds(process)
    print(f"{label} n={n} workers=8 req/s={n/elapsed:.1f} p50={ms[n//2]:.2f}ms "
          f"p95={ms[int(n*.95)]:.2f}ms cpu={end-cpu:.3f}s", flush=True)


if env.get("MEASURE_MEMORY"):
    from memory_bench import delegate, measure
    root = delegate()
else:
    root = Path("/sys/fs/cgroup")

for limit in ("cpu.max", "memory.max", "pids.max"):
    p = root / limit
    print(limit, p.read_text().strip() if p.exists() else "unknown")

def request(method, route, body=b"", headers=None):
    # Rejection paths can respond immediately after reading headers. Send
    # these small, fixed test requests in one write, then check the status.
    fields = {"Host": "localhost", "Content-Length": str(len(body)), **(headers or {})}
    lines = [f"{method} {route} HTTP/1.1", *(f"{k}: {v}" for k, v in fields.items())]
    wire = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body
    with sockets.socket(sockets.AF_UNIX) as stream:
        stream.settimeout(7)
        stream.connect(socket)
        stream.sendall(wire)
        with http.client.HTTPResponse(stream) as response:
            response.begin()
            return response.status


with serve() as proc:
    for route in ("/healthz", "/readyz"):
        assert request("GET", route) == 200
    assert request("POST", "/v1/identity", valid) == 404
    assert request("POST", "/v1/verify", valid, {"Abalone-Assertion": "duplicate"}) == 401
    assert request("POST", "/v1/verify", valid + b"," + valid) == 401
    assert request("POST", "/v1/verify", b"x"*16385) == 401
    for token in (valid, maximum):
        assert verify(token, binary=binary) == verify(token, path=socket)
    bad = [expired, valid + b"A", b"bad", valid + b"," + valid, b"x"*16385]
    if Path("downgrade").exists():
        bad.append(Path("downgrade").read_bytes())
        doc = json.loads(valid)
        for sig in doc["signatures"]:
            bad.append(json.dumps(dict(doc, signatures=[sig]), separators=(",", ":")).encode())
    for token in bad:
        cli(token, 1)
        try:
            verify(token, path=socket)
        except (PermissionError, ValueError):
            continue
        raise AssertionError("invalid accepted")
    # The two original profiles exercise HTTPS and timing below. For the
    # additional profiles exercise both clients without repeating benchmarks.
    if env.get("ABALONE_FORMAT"):
        raise SystemExit(0)
    bench("pinned", lambda _: verify(valid, binary=binary))
    bench("socket", lambda _: verify(valid, path=socket), proc)
    proc.kill()
    proc.wait()
with serve():
    assert verify(valid, path=socket) == cli()

for key, value in (("AUDIENCE", "wrong"), ("ISSUER", "wrong"), ("ALGORITHM", "EdDSA")):
    p = subprocess.run([binary, "verify"], input=valid, capture_output=True, timeout=7,
                       env=dict(env, **{"ABALONE_"+key: value}))
    assert p.returncode in (1, 2)

Path("other").mkdir()
subprocess.run([env["FIXTURE"]], cwd="other", check=True)
other = Path("other/valid").read_bytes()
original = Path("jwks").read_bytes()
Path("other/jwks").replace("jwks")
cli(valid, 1)
cli(other)
Path("jwks").write_bytes(original)
claims = cli()


sessions = [Path(f"session-{i}").read_bytes() for i in range(2, 66)]
allowed = set(sessions + [valid])


class Handler(BaseHTTPRequestHandler):
    keys = original
    gets = 0
    lookups = 0
    outage = False
    mismatch = False
    redirect = False

    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.redirect and self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/keys")
            self.end_headers()
            return
        if self.path == "/keys":
            Handler.gets += 1
            body = Handler.keys
        else:
            assert self.path == "/v1/identity"
            token = self.headers["Authorization"].removeprefix("Bearer ").encode()
            if b"." not in token:
                token = urlsafe_b64decode(token+b"==")
            assert token in allowed
            encoded = json.loads(token)["payload"].encode() if token.startswith(b"{") else token.split(b".")[1]
            payload = json.loads(urlsafe_b64decode(encoded+b"=="))
            Handler.lookups += 1
            body = json.dumps(dict(ver=1, sub="other" if self.mismatch else claims["sub"],
                                   aud=claims["aud"], sid=payload["sid"], claims={},
                                   session_expires_at=int(time.time())+600, picture=False)).encode()
        self.send_response(503 if self.outage else 200)
        self.send_header("Cache-Control", "public, max-age=300")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestOrigin(ThreadingHTTPServer):
    # CI's 128-task unit also holds 32 driver threads and 32 verifier
    # processes with their DNS workers. Bound only the test origin.
    request_queue_size = 128

    def __init__(self, address, handler):
        self.workers = ThreadPoolExecutor(max_workers=8)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        self.workers.submit(self.process_request_thread, request, client_address)

    def server_close(self):
        self.workers.shutdown()
        super().server_close()


subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=localhost", "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "subjectAltName=DNS:localhost",
                "-keyout", "key", "-out", "cert"], check=True, stderr=subprocess.DEVNULL)
server = TestOrigin(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("cert", "key")
# Let the first read in each worker perform the TLS handshake. Doing it in
# accept() serializes all 32 cold starts behind one potentially stalled peer.
server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
threading.Thread(target=server.serve_forever, daemon=True).start()
url = f"https://localhost:{server.server_port}"
cache = Path.cwd() / "cache"
env.update(ABALONE_JWKS_URL=url+"/keys", ABALONE_CA_FILE="cert", ABALONE_CACHE_DIR=str(cache))
cli(valid, 2)  # two sources
del env["ABALONE_JWKS_FILE"]
env["ABALONE_JWKS_URL"] = url.replace("localhost", "127.0.0.1") + "/keys"
cli(valid, 2)
Handler.redirect = True
env["ABALONE_JWKS_URL"] = url + "/redirect"
cli(valid, 2)
assert Handler.gets == 0
env["ABALONE_JWKS_URL"] = url + "/keys"
assert batch(lambda _: cli()) == [claims]*32
assert Handler.gets == 1
file = next(f for f in cache.glob("*.json") if json.loads(f.read_bytes()[64:])["snapshot"]["keys"])


def age(seconds):
    record = json.loads(file.read_bytes()[64:])
    record["attempt"] = 0
    for k in ("fetched", "fresh", "hard"):
        record["snapshot"][k] -= seconds
    data = json.dumps(record).encode()
    file.write_bytes(sha256(data).hexdigest().encode()+data)


Handler.outage = True
file.with_suffix(".tmp").write_bytes(b"interrupted")
cli()
assert Handler.gets == 1
age(301)
batch(lambda _: cli())
assert Handler.gets == 2
age(300)
cli(valid, 2)
assert Handler.gets == 3
Handler.outage = False
file.write_bytes(b"corrupt")
cli()
assert Handler.gets == 4
age(0)
batch(lambda _: cli(other, 1))
assert Handler.gets == 5
Handler.keys = b'{"keys":[null]}'
age(301)
cli()
assert Handler.gets == 6
Handler.keys = original
age(0)
cli()
subprocess.run([env["FIXTURE"]], cwd="other", check=True)
Handler.keys = Path("other/jwks").read_bytes()
age(0)
cli(Path("other/valid").read_bytes())
cli(valid, 1)
assert Handler.gets == 8
Handler.keys = original
age(0)
cli()
bench("warm HTTPS CLI", lambda _: cli())


def cold(i):
    r = subprocess.run([binary, "verify"], input=valid, capture_output=True, timeout=7,
                       env=dict(env, ABALONE_CACHE_DIR=str(cache/str(i))))
    assert r.returncode == 0


bench("cold HTTPS CLI", cold, n=32)
env.update(ABALONE_LOOKUP_URL=url+"/v1/identity", ABALONE_LOOKUP_CA_FILE="cert")
with serve() as proc:
    def lookup(_):
        return verify(valid, path=socket, identity=True)
    for attr in ("outage", "mismatch"):
        setattr(Handler, attr, True)
        try:
            lookup(0)
        except PermissionError:
            pass
        else:
            raise AssertionError("lookup failed open")
        assert verify(valid, path=socket) == claims
        setattr(Handler, attr, False)
    batch(lookup)
    assert Handler.lookups == 3
    bench("identity warm", lookup, proc)
    assert Handler.lookups == 3
    bench("identity cold", lambda i: verify(sessions[i], path=socket, identity=True), proc, 64)
    assert Handler.lookups == 67
if env.get("MEASURE_MEMORY"):
    measure(root, serve, valid, sessions, socket, claims["sub"])

ctx.load_verify_locations("cert")
ctx.verify_mode = ssl.CERT_REQUIRED
env.pop("ABALONE_JWKS_URL")
env.update(ABALONE_JWKS_FILE=str(Path.cwd()/"jwks"),
           ABALONE_CLIENT_CERT_FILE="cert", ABALONE_CLIENT_KEY_FILE="key")
with serve():
    assert verify(valid, path=socket, identity=True)["identity"]["sid"] == claims["sid"]
server.shutdown()
server.server_close()
