#!/usr/bin/env python3
"""Run every benchmark suite and keep its records, for compare.py.

    python bench/run.py --bin bench/build/bin --out bench/results/<label>

Each suite writes <out>/<suite>.json (Google Benchmark format) and
<out>/<suite>.txt (its console report); <out>/meta.json says what was measured:
commit, whether the tree was dirty, compiler and machine as the suites report
them, and the arguments each suite ran with. Run it again on the same machine
after a change and hand both directories to compare.py.

Repetitions are per suite: the micro-suites are cheap and get more rounds, the
live ones (bench_transport, bench_file, bench_node) are slow and noisy and get fewer, and
bench_path is deterministic by construction (one seed is one reference run).
"""

import argparse
import datetime
import json
import os
import platform
import subprocess
import sys
import time

# suite -> extra arguments; repetitions come from --repetitions / --live-repetitions.
SUITES = {
    "bench_rx": [],
    "bench_tx": [],
    "bench_json": [],
    "bench_mem": [],
    "bench_dht": [],
    "bench_crypto": [],
    "bench_path": [],
    "bench_node": [],
    "bench_transport": [],
    "bench_file": [],
}
LIVE = {"bench_transport", "bench_file", "bench_node"}
DETERMINISTIC = {"bench_path"}


def git(*args):
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True, check=True,
                              cwd=os.path.dirname(os.path.abspath(__file__))).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def find_binary(bin_dir, suite):
    for name in (suite + ".exe", suite):
        path = os.path.join(bin_dir, name)
        if os.path.isfile(path):
            return path
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bin", required=True, help="directory holding the bench_* binaries")
    ap.add_argument("--out", required=True, help="directory to write the results to")
    ap.add_argument("--repetitions", type=int, default=7, help="rounds for the micro-suites (default 7)")
    ap.add_argument("--live-repetitions", type=int, default=3,
                    help="rounds for bench_transport, bench_file and bench_node (default 3)")
    ap.add_argument("--only", nargs="*", default=None, help="run only these suites")
    ap.add_argument("--skip", nargs="*", default=[], help="skip these suites")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    meta_path = os.path.join(args.out, "meta.json")
    previous = {}
    if os.path.isfile(meta_path):  # a partial re-run (--only) keeps what the others recorded
        with open(meta_path, encoding="utf-8") as f:
            previous = json.load(f).get("suites", {})
    meta = {
        "date": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "commit": git("rev-parse", "HEAD"),
        "dirty": bool(git("status", "--porcelain", "--untracked-files=no")),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "suites": dict(previous),
    }

    failed = []
    for suite, extra in SUITES.items():
        if args.only is not None and suite not in args.only:
            continue
        if suite in args.skip:
            continue
        exe = find_binary(args.bin, suite)
        if not exe:
            print(f"-- {suite}: not built, skipped")
            meta["suites"][suite] = {"skipped": "not built"}
            continue
        reps = 1 if suite in DETERMINISTIC else args.live_repetitions if suite in LIVE else args.repetitions
        json_path = os.path.join(args.out, suite + ".json")
        cmd = [exe, f"--benchmark_out={json_path}", "--benchmark_out_format=json",
               f"--benchmark_repetitions={reps}", "--benchmark_color=false", *extra]
        print(f"-- {suite} ({reps} round{'s' if reps != 1 else ''})", flush=True)
        t0 = time.monotonic()
        with open(os.path.join(args.out, suite + ".txt"), "w", encoding="utf-8", errors="replace") as log:
            rc = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT).returncode
        secs = time.monotonic() - t0
        meta["suites"][suite] = {"args": cmd[1:], "seconds": round(secs, 1), "exit_code": rc}
        if rc != 0:
            failed.append(suite)
            print(f"   FAILED (exit {rc}), see {suite}.txt")
        else:
            try:
                with open(json_path, encoding="utf-8") as f:
                    d = json.load(f)
                meta["suites"][suite]["records"] = len(d.get("benchmarks", []))
                meta.setdefault("context", d.get("context", {}))
            except (OSError, ValueError) as e:
                failed.append(suite)
                print(f"   no readable JSON: {e}")
            print(f"   {secs:.0f} s")

    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
        f.write("\n")
    if failed:
        print("failed:", ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
