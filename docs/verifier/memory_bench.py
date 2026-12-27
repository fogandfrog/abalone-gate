"""Linux cgroup v2 memory pass. Run only inside a dedicated delegated unit."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import statistics
import subprocess
import threading

from client import verify

# PID 0 moves only the calling shell. exec keeps that PID and cgroup.
# Python, the test origin, fixture generator and input data stay in driver.
ENTER = ['sh', '-ec', 'echo 0 > "$1/cgroup.procs"; shift; exec "$@"', 'enter']


def delegate():
    path = Path("/proc/self/cgroup").read_text().strip().removeprefix("0::/")
    if not path.endswith("/driver") or ".." in Path(path).parts:
        raise RuntimeError("expected DelegateSubgroup=driver")
    unit = Path("/sys/fs/cgroup") / path
    root = unit.parent
    (root / "cgroup.subtree_control").write_text("+memory")
    if not (root / "memory.peak").exists():
        raise RuntimeError("memory.peak is required")
    return root


def kib(group, counter):
    return int((group / ("memory." + counter)).read_text()) // 1024


@contextmanager
def isolated(root, name):
    group = root / name
    group.mkdir()
    try:
        assert not (group / "cgroup.procs").read_text()
        assert kib(group, "peak") == 0
        yield group
    finally:
        group.rmdir()


def wave(workers, fn):
    gate = threading.Barrier(workers, timeout=10)

    def run(i):
        gate.wait()
        fn(i)

    with ThreadPoolExecutor(workers) as pool:
        list(pool.map(run, range(workers)))


def measure(root, serve, token, sessions, socket, subject):
    binary = os.environ["BIN"]
    https = dict(os.environ)
    pinned = dict(https, ABALONE_JWKS_FILE=str(Path("jwks").resolve()))
    del pinned["ABALONE_JWKS_URL"]

    def call(command, settings):
        p = subprocess.run([*command, "verify"], input=token, capture_output=True,
                           env=settings, timeout=10, check=True)
        assert json.loads(p.stdout)["sub"] == subject

    for mode, settings in (("pinned", pinned), ("warm", https), ("cold", https)):
        def config(key):
            if mode == "cold":
                return dict(settings, ABALONE_CACHE_DIR=str(Path(key).resolve()))
            return settings

        # GNU time forks from its own small process image and waits for exactly
        # one verifier. Keep it out of the aggregate memory and timing passes.
        samples = []
        for i in range(16):
            call(["/usr/bin/time", "-f", "%M", "-o", "rss", binary], config(f"rss-{i}"))
            samples.append(int(Path("rss").read_text()))
        assert min(samples) > 0
        print(f"CLI {mode} n=16 medianPeakRssKiB={statistics.median(samples)} "
              f"maxPeakRssKiB={max(samples)}", flush=True)

    cases = ("pinned", "warm", "cold", "socket", "identity-hit", "identity-miss")
    for workers in (1, 8, 16, 32):
        for case in cases:
            label = f"{case}-{workers}"
            settings = pinned if case in ("pinned", "socket") else https
            with isolated(root, label) as group:
                command = [*ENTER, str(group), binary]
                if case in ("pinned", "warm", "cold"):
                    def invoke(i):
                        cfg = settings
                        if case == "cold":
                            cfg = dict(settings, ABALONE_CACHE_DIR=str(Path(f"{label}-{i}").resolve()))
                        call(command, cfg)

                    idle = 0
                    # A fresh group per batch captures transient workers even
                    # when they exit between userspace samples.
                    wave(workers, invoke)
                    first = kib(group, "peak")
                    with ThreadPoolExecutor(workers) as pool:
                        list(pool.map(invoke, range(workers, workers + 128)))
                    loaded = kib(group, "peak")
                else:
                    identity = case != "socket"
                    with serve(command, settings) as process:
                        assert (group / "cgroup.procs").read_text().split() == [str(process.pid)]
                        if case == "identity-hit":
                            verify(token, path=socket, identity=True)
                        idle = kib(group, "current")

                        def request(i):
                            data = sessions[i] if case == "identity-miss" else token
                            result = verify(data, path=socket, identity=identity)
                            assert result["sub"] == subject

                        wave(workers, request)
                        first = kib(group, "peak")
                        total = len(sessions) if case == "identity-miss" else workers + 128
                        with ThreadPoolExecutor(workers) as pool:
                            list(pool.map(request, range(workers, total)))
                        loaded = kib(group, "peak")
                assert 0 < first <= loaded
                print(f"memory {case} workers={workers} idleKiB={idle} "
                      f"burstPeakKiB={first} runPeakKiB={loaded}", flush=True)
