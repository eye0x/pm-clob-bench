#!/usr/bin/env python3
"""Median of the pm_bench runs saved by capture.sh, and the README table built from them.

  python3 results/medians.py results/<run folder>            # print the medians
  python3 results/medians.py results/<run folder> --write    # also update README.md

The README table, the headline and the "between X and Y" sentence are rewritten
only from these files, so they cannot drift from results/.
"""
import glob
import os
import re
import statistics
import sys

STAGES = ["parse", "read", "decide", "sign", "json", "hmac", "total"]
COLS = ["p50", "p90", "p99", "max", "alloc"]
ROWS = [  # README label, stage
    ("Parse market frame", "parse"),
    ("Read book", "read"),
    ("Decide (toy, see below)", "decide"),
    ("Sign (EIP-712 digest + secp256k1)", "sign"),
    ("Serialize order body (JSON)", "json"),
    ("L2 headers (HMAC)", "hmac"),
]


def read_run(path):
    out = {}
    for line in open(path):
        f = line.split()
        if len(f) == 6 and f[0] in STAGES:
            out[f[0]] = dict(zip(COLS, map(float, f[1:])))
    if set(out) != set(STAGES) or "ALL OK" not in open(path).read():
        sys.exit("%s: incomplete or failed run" % path)
    return out


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    folder = sys.argv[1]
    files = sorted(glob.glob(os.path.join(folder, "pm_bench_run*.txt")))
    if len(files) < 3:
        sys.exit("need at least 3 pm_bench_run*.txt in %s" % folder)
    runs = [read_run(f) for f in files]
    med = {s: {c: statistics.median(r[s][c] for r in runs) for c in COLS} for s in STAGES}

    print("runs: %s" % ", ".join(os.path.basename(f) for f in files))
    print("%-8s %s   median" % ("stage", "  ".join("%9s" % ("run%d p50" % (i + 1)) for i in range(len(runs)))))
    for s in STAGES:
        print("%-8s %s   %8.3f" % (s, "  ".join("%9.3f" % r[s]["p50"] for r in runs), med[s]["p50"]))
    p50s = [r["total"]["p50"] for r in runs]
    print("total p90 median %.3f, p99 median %.3f, alloc/iter %.2f"
          % (med["total"]["p90"], med["total"]["p99"], med["total"]["alloc"]))
    share = 100.0 * med["sign"]["p50"] / med["total"]["p50"]
    print("sign share of total p50: %.1f%%" % share)

    if "--write" not in sys.argv:
        return
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "README.md")
    s = open(path).read()
    table = ["| Stage | p50 (µs), median of %d runs | Heap allocations |" % len(runs), "|---|---|---|"]
    for label, st in ROWS:
        table.append("| %s | %.3f | %d |" % (label, med[st]["p50"], round(med[st]["alloc"])))
    s, n1 = re.subn(r"\| Stage \| p50[^\n]*\n\|---\|---\|---\|\n(?:\|[^\n]*\|\n)+", "\n".join(table) + "\n", s, count=1)
    s, n2 = re.subn(r"\*\*p50 [0-9.]+ µs \| p99 [0-9.]+ µs \| [0-9]+ heap allocations per order",
                    "**p50 %.0f µs | p99 %.0f µs | %d heap allocations per order"
                    % (med["total"]["p50"], med["total"]["p99"], round(med["total"]["alloc"])), s, count=1)
    s, n3 = re.subn(r"The signature takes [0-9]+% of the total\. Across repeated runs, total p50 stayed between "
                    r"[0-9.]+ and [0-9.]+ µs\.",
                    "The signature takes %.0f%% of the total. Across repeated runs, total p50 stayed between "
                    "%.1f and %.1f µs." % (share, min(p50s), max(p50s)), s, count=1)
    if (n1, n2, n3) != (1, 1, 1):
        sys.exit("README.md: table/headline/sentence not found (%d %d %d)" % (n1, n2, n3))
    open(path, "w").write(s)
    print("README.md updated")


if __name__ == "__main__":
    main()
