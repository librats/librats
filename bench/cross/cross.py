#!/usr/bin/env python3
"""librats against other P2P libraries: build the peers, measure, print the tables.

    python bench/cross/cross.py build [--old 2.1.4]
    python bench/cross/cross.py run --out bench/cross/results/<label>.json
    python bench/cross/cross.py report bench/cross/results/<label>.json

What is measured, and the rules it is measured by, are in README.md next to this
file. Needs psutil; Go, Rust and Node.js are each optional, and a library whose
toolchain is missing is left out.
"""

import argparse
import ctypes
import datetime
import functools
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
EXE = ".exe" if os.name == "nt" else ""
MIB = 1 << 20

# key -> (label, binary, transport)
SUBJECTS = {
    "librats-tcp": ("librats, TCP", "peer_librats", "tcp"),
    "librats-udp": ("librats, UDP", "peer_librats", "udp"),
    "node-tcp": ("librats from Node.js, TCP", "librats-node", "tcp"),
    "node-udp": ("librats from Node.js, UDP", "librats-node", "udp"),
    "old-tcp": ("librats (old), TCP", "peer_librats_old", "tcp"),
    "old-udp": ("librats (old), UDP", "peer_librats_old", "udp"),
    "go-tcp": ("go-libp2p, TCP", "peer_go", "tcp"),
    "go-quic": ("go-libp2p, QUIC", "peer_go", "quic"),
    "rust-tcp": ("rust-libp2p, TCP", "peer_rust", "tcp"),
    "rust-quic": ("rust-libp2p, QUIC", "peer_rust", "quic"),
    "js-tcp": ("js-libp2p, TCP", "js", "tcp"),
}
SCENARIOS = ["footprint", "rtt", "bulk", "small", "path"]
ACK_KIB = [64, 256, 1024]              # acknowledgement cadences swept by `bulk`
LOSSES = [0, 0.5, 1, 2, 5]             # per cent, each direction, swept by `path`
PATH = {"rtt-ms": 40, "mbit": 100, "queue-kb": 500}


# ── build ────────────────────────────────────────────────────────────────────

def sh(cmd, cwd=None, env=None):
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=cwd, check=True, env=env)


def build(args):
    out = os.path.join(args.build, "bin")
    os.makedirs(out, exist_ok=True)

    def librats(root, name, tree):
        tree = os.path.join(args.build, tree)
        sh(["cmake", "-S", os.path.join(HERE, "peers", "librats"), "-B", tree, "-G", "Ninja",
            "-DCMAKE_BUILD_TYPE=Release", f"-DLIBRATS_ROOT={root.replace(os.sep, '/')}"])
        sh(["cmake", "--build", tree])
        shutil.copy2(os.path.join(tree, "peer_librats" + EXE), os.path.join(out, name + EXE))
        shutil.copy2(os.path.join(tree, "udp_path" + EXE), os.path.join(out, "udp_path" + EXE))

    librats(ROOT, "peer_librats", "librats")
    if args.old:
        old = os.path.join(args.build, "old-src")
        if not os.path.isdir(old):
            sh(["git", "clone", "--quiet", "--shared", ROOT, old])
        sh(["git", "-C", old, "checkout", "--quiet", args.old])
        sh(["git", "-C", old, "submodule", "update", "--init", "--recursive"])
        librats(old, "peer_librats_old", "librats-old")
    if shutil.which("go"):
        sh(["go", "build", "-trimpath", "-ldflags", "-s -w", "-o", os.path.join(out, "peer_go" + EXE), "."],
           cwd=os.path.join(HERE, "peers", "go-libp2p"))
    if shutil.which("cargo"):
        target = os.path.join(args.build, "rust")
        sh(["cargo", "build", "--release", "--locked", "--target-dir", target], cwd=os.path.join(HERE, "peers", "rust-libp2p"))
        shutil.copy2(os.path.join(target, "release", "peer_rust" + EXE), os.path.join(out, "peer_rust" + EXE))
    npm = shutil.which("npm")
    if npm:
        sh([npm, "ci", "--no-audit", "--no-fund"], cwd=os.path.join(HERE, "peers", "js-libp2p"))
        addon = os.path.join(ROOT, "nodejs")
        sh([npm, "ci", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=addon)
        sh(["node", os.path.join("scripts", "build-librats.js")], cwd=addon)
        sh([npm, "run", "build"], cwd=addon)


# ── processes ────────────────────────────────────────────────────────────────

@functools.cache
def cycles_per_second():
    """The rate of the cycle counter Windows charges threads by (the TSC)."""
    k = ctypes.windll.kernel32
    k.GetCurrentThread.restype = ctypes.c_void_p
    thread, n, rates = ctypes.c_void_p(k.GetCurrentThread()), ctypes.c_ulonglong(), []
    for _ in range(8):      # the best of a few: a preempted spin reads low
        k.QueryThreadCycleTime(thread, ctypes.byref(n))
        c0, t0 = n.value, time.perf_counter()
        while time.perf_counter() - t0 < 0.03:
            pass
        k.QueryThreadCycleTime(thread, ctypes.byref(n))
        rates.append((n.value - c0) / (time.perf_counter() - t0))
    return max(rates)


class Proc:
    """A peer process: line-based stdout, commands on stdin, counters from outside."""

    def __init__(self, cmd):
        import psutil
        self.spawned = time.perf_counter()
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.ps = psutil.Process(self.p.pid)

    def expect(self, word, timeout):
        got = []
        t = threading.Thread(target=lambda: got.append(self.p.stdout.readline()), daemon=True)
        t.start()
        t.join(timeout)
        if not got or not got[0].startswith(word):
            raise RuntimeError(f"expected {word}, got {got}")
        return got[0][len(word):].strip()

    def go(self, line="GO"):
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()

    def cpu(self):
        """CPU seconds so far. Windows' own figure moves in 15.6 ms ticks, too coarse for
        a hundred handshakes, so there it is cycles over the counter's rate."""
        if os.name != "nt":
            t = self.ps.cpu_times()
            return t.user + t.system
        n = ctypes.c_ulonglong()
        if not ctypes.windll.kernel32.QueryProcessCycleTime(ctypes.c_void_p(int(self.p._handle)), ctypes.byref(n)):
            raise ctypes.WinError()
        return n.value / cycles_per_second()

    def rss(self):
        return self.ps.memory_info().rss

    def private(self):
        """Memory that is this process's own whatever else runs: code pages do not count,
        which become shared the moment a client of the same binary starts."""
        if os.name == "nt":
            return self.ps.memory_info().private
        with open(f"/proc/{self.p.pid}/smaps_rollup", encoding="ascii") as f:
            return next(int(line.split()[1]) * 1024 for line in f if line.startswith("Anonymous:"))

    def settle(self):
        self.go("SETTLE")
        self.expect("SETTLED", 30)
        time.sleep(0.2)
        return self.private()

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(5)
        except (OSError, subprocess.TimeoutExpired):
            self.p.kill()
            self.p.wait()


class Rig:
    def __init__(self, bin_dir):
        self.bin = bin_dir

    def command(self, subject):
        _, binary, transport = SUBJECTS[subject]
        node = shutil.which("node")
        if binary == "librats-node":
            package = os.environ.get("LIBRATS_NODE", os.path.join(ROOT, "nodejs"))
            built = os.path.isfile(os.path.join(package, "build", "Release", "librats.node"))
            return [node, "--expose-gc", os.path.join(HERE, "peers", "librats-node", "peer.cjs")] if node and built else None
        if binary == "js":
            peer = os.path.join(HERE, "peers", "js-libp2p", "peer.mjs")
            return [node, "--expose-gc", peer] if node and os.path.isdir(os.path.join(os.path.dirname(peer), "node_modules")) else None
        path = os.path.join(self.bin, binary + EXE)
        return [path] if os.path.isfile(path) else None

    def start(self, subject, mode, **options):
        argv = self.command(subject) + [mode, "--transport", SUBJECTS[subject][2]]
        for key, value in options.items():
            argv += ["--" + key, str(value)]
        return Proc(argv)

    def listen(self, subject):
        server = self.start(subject, "listen")
        addr = server.expect("READY", 30)
        return server, addr, (time.perf_counter() - server.spawned) * 1000

    def exchange(self, subject, mode, via=None, **options):
        """One client against one fresh listener; CPU is both processes together."""
        server, addr, _ = self.listen(subject)
        path = client = None
        try:
            if via:
                parts = addr.split("/")
                direct = f"127.0.0.1:{parts[4]}" if addr.startswith("/") else addr
                path = Proc([os.path.join(self.bin, "udp_path" + EXE), "--to", direct]
                            + [x for k, v in via.items() for x in ("--" + k, str(v))])
                port = path.expect("READY", 10).rsplit(":", 1)[1]
                if addr.startswith("/"):
                    parts[4] = port
                    addr = "/".join(parts)
                else:
                    addr = "127.0.0.1:" + port
            client = self.start(subject, mode, addr=addr, **options)
            client.expect("PREPARED", 60)
            before = server.cpu() + client.cpu()
            client.go()
            result = json.loads(client.expect("RESULT", 130))
            result["cpu_s"] = server.cpu() + client.cpu() - before
            return result
        finally:
            for p in (client, path, server):
                if p:
                    p.close()


# ── scenarios: each returns {metric: value} for one run ──────────────────────

def footprint(rig, subject, args):
    server, addr, start_ms = rig.listen(subject)
    client = None
    try:
        time.sleep(3)
        out = {"start_ms": start_ms, "idle_rss_mb": server.rss() / MIB, "threads": server.ps.num_threads()}
        idle = server.settle()
        client = rig.start(subject, "dial", addr=addr, peers=args.peers)
        client.expect("PREPARED", 180)
        before = server.cpu() + client.cpu()
        client.go()
        result = json.loads(client.expect("RESULT", 60))
        cpu = server.cpu() + client.cpu() - before
        if result["connected"] != args.peers:
            raise RuntimeError(f"{result['connected']} of {args.peers} peers connected")
        time.sleep(2)
        held_rss = server.rss()
        out.update(dials_per_s=args.peers / result["ms"] * 1000, handshake_cpu_ms=cpu / args.peers * 1000,
                   held_rss_mb=held_rss / MIB, idle_private_mb=idle / MIB,
                   peer_kb=(server.settle() - idle) / args.peers / 1024)
        return out
    finally:
        for p in (client, server):
            if p:
                p.close()


def rtt(rig, subject, args):
    r = rig.exchange(subject, "rtt", count=args.pings, size=64)
    return {"p50_us": r["p50_us"], "p99_us": r["p99_us"]}


def bulk(rig, subject, args):
    out = {}
    for ack in ACK_KIB:
        r = rig.exchange(subject, "stream", bytes=args.bulk_mib * MIB, frame=65536, ack=ack * 1024)
        out[f"mb_per_s@{ack}"] = r["bytes"] / r["seconds"] / 1e6
        out[f"cpu_s_per_gb@{ack}"] = r["cpu_s"] / (r["bytes"] / 1e9)
    return out


def small(rig, subject, args):
    out = {}
    for batch in (0, 1) if SUBJECTS[subject][1] in ("peer_go", "peer_rust", "js") else (0,):
        r = rig.exchange(subject, "stream", bytes=args.small * 256, frame=256, credit=MIB, ack=65536, batch=batch)
        tag = "_batched" if batch else ""
        out["msg_per_s" + tag] = args.small / r["seconds"]
        out["cpu_us_per_msg" + tag] = r["cpu_s"] / args.small * 1e6
    return out


def path(rig, subject, args):
    if SUBJECTS[subject][2] == "tcp":
        return None         # the emulator carries datagrams
    def one(loss):
        r = rig.exchange(subject, "stream", via={**PATH, "loss": loss, "seed": args.round + 1},
                         seconds=args.path_seconds, frame=16384, ack=65536)
        return f"mbit_per_s@{loss}", r["bytes"] * 8 / r["seconds"] / 1e6
    # Side by side: the modelled link is what limits each of these, not the processor.
    # Every emulator spins on a core of its own, hence the count.
    with ThreadPoolExecutor(max(1, min(len(LOSSES), (os.cpu_count() or 1) // 4))) as pool:
        return dict(pool.map(one, LOSSES))


def run(args):
    import psutil
    rig = Rig(os.path.join(args.build, "bin"))
    subjects = [s for s in (args.subjects or SUBJECTS) if rig.command(s)]
    data = {"meta": meta(psutil, args.build), "args": {k: v for k, v in vars(args).items() if k not in ("func", "build", "out")}, "runs": {}}
    if os.path.isfile(args.out):        # measuring a scenario again replaces that scenario only
        with open(args.out, encoding="utf-8") as f:
            data["runs"] = json.load(f)["runs"]
    for name in args.scenarios or SCENARIOS:
        # Round by round, not library by library: a machine that warms up slows them all.
        rows = {s: [] for s in subjects}
        for args.round in range(args.rounds):
            order = subjects[args.round % len(subjects):] + subjects[:args.round % len(subjects)]
            for s in order:
                try:
                    r = globals()[name](rig, s, args)
                except (RuntimeError, OSError) as e:
                    r = {"error": str(e)}
                if r:
                    rows[s].append(r)
                    print(f"{name:10} {args.round + 1} {s:12}", {k: round(v, 2) if isinstance(v, float) else v for k, v in r.items()}, flush=True)
        data["runs"].setdefault(name, {}).update({s: r for s, r in rows.items() if r})
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8", newline="\n") as f:
            json.dump(data, f, indent=1)
            f.write("\n")


def first_line(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True).stdout.strip().splitlines()[0]
    except (OSError, IndexError):
        return ""


def cpu_name():
    try:
        if os.name == "nt":
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as k:
                return winreg.QueryValueEx(k, "ProcessorNameString")[0].strip()
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            return next(line.split(":", 1)[1].strip() for line in f if line.startswith("model name"))
    except (OSError, StopIteration):
        return platform.processor()


def meta(psutil, build_dir):
    battery = psutil.sensors_battery() if hasattr(psutil, "sensors_battery") else None
    return {"date": datetime.date.today().isoformat(), "cpu": cpu_name(),
            "cores": psutil.cpu_count(logical=False), "threads": psutil.cpu_count(),
            "ram_gb": round(psutil.virtual_memory().total / 2**30), "os": platform.platform(),
            "on_battery": bool(battery and not battery.power_plugged),
            "librats": first_line(["git", "-C", ROOT, "describe", "--tags", "--always"]),
            "librats_old": first_line(["git", "-C", os.path.join(build_dir, "old-src"), "describe", "--tags", "--always"]),
            "compiler": first_line(["g++", "--version"]), "go": first_line(["go", "version"]),
            "rust": first_line(["rustc", "--version"]), "node": first_line(["node", "--version"])}


# ── report ───────────────────────────────────────────────────────────────────

def med(rows, key):
    values = [r[key] for r in rows if key in r]
    return statistics.median(values) if values else None


def summary(data):
    """{subject: {metric: median}}; `bulk` is each library's best cadence."""
    out = {}
    for name, by_subject in data["runs"].items():
        for s, rows in by_subject.items():
            m = out.setdefault(s, {})
            keys = {k for r in rows for k in r if k != "error"}
            for k in sorted(keys):
                m[k] = med(rows, k)
            if name == "bulk" and keys:
                best = max(ACK_KIB, key=lambda a: m.get(f"mb_per_s@{a}") or 0)
                m["mb_per_s"], m["cpu_s_per_gb"], m["best_ack_kib"] = m[f"mb_per_s@{best}"], m[f"cpu_s_per_gb@{best}"], best
    return out


ROWS = [("Start, exec to listening, ms", "start_ms", 0), ("Memory, idle, MB", "idle_rss_mb", 1),
        ("Threads, idle", "threads", 0),
        ("Memory, 100 peers, MB", "held_rss_mb", 1), ("Memory per peer, KB", "peer_kb", 1),
        ("Connections per second", "dials_per_s", 0), ("CPU per handshake, ms", "handshake_cpu_ms", 2),
        ("Round trip, median, us", "p50_us", 0), ("Round trip, p99, us", "p99_us", 0),
        ("Bulk, MB/s", "mb_per_s", 0), ("CPU per GB, s", "cpu_s_per_gb", 2),
        ("256 B messages per second", "msg_per_s", 0), ("... batched by the application", "msg_per_s_batched", 0),
        ("CPU per message, us", "cpu_us_per_msg", 2), ("... batched by the application", "cpu_us_per_msg_batched", 2)]


def report(args):
    with open(args.file, encoding="utf-8") as f:
        data = json.load(f)
    s = summary(data)
    subjects = [k for k in SUBJECTS if k in s]
    fmt = lambda v, d: "-" if v is None else f"{v:,.{d}f}".replace(",", " ")
    rows = ROWS + [(f"Path with {l} % loss, Mbit/s", f"mbit_per_s@{l}", 1) for l in LOSSES]
    print("| |", " | ".join(SUBJECTS[k][0] for k in subjects), "|")
    print("|:--|" + "--:|" * len(subjects))
    for label, key, digits in rows:
        if any(key in s[k] for k in subjects):
            print(f"| {label} |", " | ".join(fmt(s[k].get(key), digits) for k in subjects), "|")
    failed = [f"{n}/{k}: {r['error']}" for n, by in data["runs"].items() for k, rs in by.items() for r in rs if "error" in r]
    if failed:
        print("\nFailed runs:\n" + "\n".join(failed))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build", default=os.path.join(HERE, "build"), help="build directory (default: %(default)s)")
    sub = ap.add_subparsers(required=True)
    b = sub.add_parser("build")
    b.add_argument("--old", help="also build this librats tag, as the `old` subjects")
    b.set_defaults(func=build)
    r = sub.add_parser("run")
    r.add_argument("--out", required=True)
    r.add_argument("--rounds", type=int, default=5)
    r.add_argument("--subjects", nargs="+", choices=SUBJECTS)
    r.add_argument("--scenarios", nargs="+", choices=SCENARIOS)
    r.add_argument("--peers", type=int, default=100)
    r.add_argument("--pings", type=int, default=5000)
    r.add_argument("--bulk-mib", type=int, default=512)
    r.add_argument("--small", type=int, default=500_000)
    r.add_argument("--path-seconds", type=int, default=8)
    r.set_defaults(func=run)
    p = sub.add_parser("report")
    p.add_argument("file")
    p.set_defaults(func=report)
    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    sys.exit(main())
