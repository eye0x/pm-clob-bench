# results

Raw output behind the numbers in the top-level README, and `sdk_parity.md`, the byte-for-byte signing comparison with the official SDKs.

Each run lives in its own folder, created by `capture.sh`:

| File | Content |
|---|---|
| `env.txt` | date, kernel, pinned core, commit (`-dirty` if the tree had uncommitted changes) |
| `compiler.txt` | g++, libsecp256k1, OpenSSL, Python and SDK versions |
| `lscpu.txt` | CPU model, cache sizes, flags |
| `build.txt` | full build log (it must show zero warnings) |
| `selftests.txt` | `make test` output (each test ends with `ALL OK`) |
| `sdk_parity.txt` | `make parity` output, when the official SDKs are installed |
| `pm_bench_run1..3.txt` | three pinned `pm_bench` runs |

To reproduce on your own machine:

```bash
./results/capture.sh 1    # pin to core 1
```

After a run, `medians.py` prints the per-stage medians and rewrites the README table from these files:

```bash
python3 results/medians.py results/<run folder> --write
```

Numbers from a different CPU, compiler or kernel are not comparable one to one.
The stage breakdown (signature about 80% of the total) should still hold.
