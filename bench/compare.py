#!/usr/bin/env python3
"""Compare two result directories written by run.py.

    python bench/compare.py bench/results/<before> bench/results/<after> [--threshold 5]

Records are matched by name. For each one the median over its rounds is
compared, and the rounds' spread decides whether a difference is real: a time is
reported as a regression only when the median got worse by more than the
threshold AND every round of the new run is slower than every round of the old
one (the ranges do not overlap). Anything else beyond the threshold is shown as
"noisy". The same rule applies to counters whose direction is known; the rest are
shown when they moved by more than the threshold, without a verdict.

Exit code 1 when there is at least one regression, so a script can gate on it.
"""

import argparse
import json
import os
import statistics
import sys

# Counters where bigger is better; every other known one is lower-is-better.
HIGHER_IS_BETTER = {"mb_per_s", "items_per_second", "bytes_per_second", "utilisation", "utilization",
                    "jain", "goodput"}
LOWER_IS_BETTER_HINTS = ("alloc", "churn", "cap", "recv", "send", "iov", "threads", "wakeups", "rss",
                         "thread_count", "cpu", "cycles", "reports", "resident", "bytes_per_peer", "p95", "p99",
                         "late", "freeze", "retrans", "reductions", "hidden", "peak")
SKIP_KEYS = {"name", "run_name", "run_type", "repetitions", "repetition_index", "threads",
             "iterations", "real_time", "cpu_time", "time_unit", "family_index",
             "per_family_instance_index", "aggregate_name", "aggregate_unit"}


def load(directory):
    records = {}
    for fn in sorted(os.listdir(directory)):
        if not fn.endswith(".json") or fn == "meta.json":
            continue
        suite = fn[:-5]
        with open(os.path.join(directory, fn), encoding="utf-8") as f:
            data = json.load(f)
        for b in data.get("benchmarks", []):
            if b.get("run_type", "iteration") != "iteration":
                continue
            key = (suite, b["name"])
            rec = records.setdefault(key, {"time": [], "counters": {}})
            rec["time"].append(float(b.get("real_time", 0.0)))
            for k, v in b.items():
                if k in SKIP_KEYS or not isinstance(v, (int, float)):
                    continue
                rec["counters"].setdefault(k, []).append(float(v))
    return records


def direction(counter):
    c = counter.lower()
    if c in HIGHER_IS_BETTER:
        return +1
    if any(h in c for h in LOWER_IS_BETTER_HINTS):
        return -1
    return 0


def verdict(old, new, better, threshold):
    """'regression' / 'improvement' / 'noisy' / '' for two lists of rounds."""
    mo, mn = statistics.median(old), statistics.median(new)
    if mo == 0 and mn == 0:
        return "", 0.0
    change = (mn - mo) / abs(mo) * 100 if mo != 0 else float("inf")
    if abs(change) <= threshold:
        return "", change
    if better == 0:
        return "changed", change
    worse = (change > 0) if better < 0 else (change < 0)
    separated = (min(new) > max(old)) if change > 0 else (max(new) < min(old))
    if not separated:
        return "noisy", change
    return ("regression" if worse else "improvement"), change


def fmt(v):
    a = abs(v)
    if a >= 1e9:
        return f"{v / 1e9:.3g}G"
    if a >= 1e6:
        return f"{v / 1e6:.3g}M"
    if a >= 1e3:
        return f"{v / 1e3:.3g}k"
    return f"{v:.3g}"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("before")
    ap.add_argument("after")
    ap.add_argument("--threshold", type=float, default=5.0, help="percent (default 5)")
    ap.add_argument("--all", action="store_true", help="also list records that did not move")
    args = ap.parse_args()

    old, new = load(args.before), load(args.after)
    rows, regressions = [], 0
    for key in sorted(set(old) | set(new)):
        suite, name = key
        if key not in old:
            rows.append((suite, name, "time", "", "", "", "new"))
            continue
        if key not in new:
            rows.append((suite, name, "time", "", "", "", "gone"))
            continue
        o, n = old[key], new[key]
        checks = []
        if any(o["time"]) or any(n["time"]):
            checks.append(("time", o["time"], n["time"], -1))
        for c in sorted(set(o["counters"]) & set(n["counters"])):
            checks.append((c, o["counters"][c], n["counters"][c], direction(c)))
        for what, a, b, better in checks:
            v, change = verdict(a, b, better, args.threshold)
            if v == "regression":
                regressions += 1
            if v or args.all:
                rows.append((suite, name, what, fmt(statistics.median(a)), fmt(statistics.median(b)),
                             f"{change:+.1f}%", v))

    if not rows:
        print(f"no record moved by more than {args.threshold:g}%")
    else:
        w = [max(len(str(r[i])) for r in rows) for i in range(7)]
        hdr = ("suite", "record", "figure", "before", "after", "change", "verdict")
        w = [max(w[i], len(hdr[i])) for i in range(7)]
        line = "  ".join(f"{{:{'<' if i < 3 or i == 6 else '>'}{w[i]}}}" for i in range(7))
        print(line.format(*hdr))
        print(line.format(*("-" * x for x in w)))
        for r in rows:
            print(line.format(*r))
    print(f"\n{regressions} regression(s) beyond {args.threshold:g}% with non-overlapping rounds")
    return 1 if regressions else 0


if __name__ == "__main__":
    sys.exit(main())
