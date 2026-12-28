#!/usr/bin/env bash
# Captures everything needed to reproduce the published numbers:
# toolchain, CPU, kernel, selftest results and the raw pm_bench output.
# Run from the repository root on the benchmark machine:
#
#   ./results/capture.sh [cpu]      # default cpu 1
#
# Output goes to results/<hostname-free label>/ so no machine name is stored.
set -euo pipefail

CPU="${1:-1}"
OUT="results/$(date -u +%Y-%m-%d)-$(uname -m)"
mkdir -p "$OUT"

{
  echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "kernel:   $(uname -sr)"
  echo "cpu_pin:  $CPU"
  echo "commit:   $(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
} > "$OUT/env.txt"

g++ --version | head -1                       > "$OUT/compiler.txt"
pkg-config --modversion libsecp256k1 2>/dev/null | sed 's/^/libsecp256k1 /' >> "$OUT/compiler.txt" || true
openssl version                              >> "$OUT/compiler.txt"
lscpu                                         > "$OUT/lscpu.txt"

make clean >/dev/null
make all 2>&1 | tee "$OUT/build.txt"
make test 2>&1 | tee "$OUT/selftests.txt"

# Signing parity, only if the official SDKs are installed (see parity/).
if python3 -c "import py_clob_client_v2, polymarket" 2>/dev/null; then
  make parity 2>&1 | tee "$OUT/sdk_parity.txt"
else
  echo "official SDKs not installed: parity skipped" | tee "$OUT/sdk_parity.txt"
fi

for i in 1 2 3; do
  taskset -c "$CPU" ./build/pm_bench 2>&1 | tee "$OUT/pm_bench_run$i.txt"
done

echo
echo "saved in $OUT"
