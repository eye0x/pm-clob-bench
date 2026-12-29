# pm-clob-bench

Reproducible latency benchmark and local exchange simulators for a Polymarket order path in C++20: book update in, signed and serialized order out.

**p50 37 µs | p99 46 µs | 5 heap allocations per order, all inside the signing and HMAC libraries**

Measured offline on an AWS c6i.large (2 vCPUs) with libsecp256k1.

## Where the time goes

| Stage | p50 (µs), median of 3 runs | Heap allocations |
|---|---|---|
| Parse market frame | 1.690 | 0 |
| Read book | 0.115 | 0 |
| Decide (toy, see below) | 0.062 | 0 |
| Sign (EIP-712 digest + secp256k1) | 30.400 | 2 |
| Serialize order body (JSON) | 2.067 | 0 |
| L2 headers (HMAC) | 2.374 | 3 |

The signature takes 83% of the total. Across repeated runs, total p50 stayed between 36.6 and 36.8 µs.

**The decision stage in this repository is a toy.** In the private engine it takes 0.13 µs at p50, about 0.4% of the total, so the numbers stay comparable.

## What this measures, and what it leaves out

- **Measured:** user-space compute time on one core, offline, from a market frame in memory to a signed and serialized order.
- **Left out:** kernel, network card, network and exchange time.
- **Order type:** The benchmark signs for CTF markets (domain "2"). The signer also implements the Protocol V2 domain ("3"), but market discovery and V2 balances are not in this repository.
- **Signing parity:** domain separator, order hash and signature match the official SDKs (py-clob-client-v2 1.2.3 and polymarket-client 0.24.0) byte for byte, on 12 cases: protocol v1 and v2, BUY and SELL, signature types 0 and 3. The table is in `results/sdk_parity.md`.

For scale, the private engine saw a live order round trip of 33-40 ms from AWS Dublin. Compute time is about 0.1% of that.

## Run it

```bash
# Debian/Ubuntu
sudo apt update
sudo apt install build-essential pkg-config libsecp256k1-dev libcurl4-openssl-dev libssl-dev nlohmann-json3-dev

make all
make test                      # selftests of the published modules
taskset -c 1 ./build/pm_bench  # pinned to one core

# signing parity against the official SDKs
sudo apt install python3-venv
python3 -m venv .venv && . .venv/bin/activate
pip install py-clob-client-v2==1.2.3 polymarket-client==0.24.0
make parity                    # byte-for-byte signing check against the official SDKs
```

Without libsecp256k1 the build falls back to an OpenSSL signer, which is much slower. `results/capture.sh` saves the raw output, compiler version and `lscpu` behind the published numbers in `results/`.

## Break your bot on a laptop

`sim/fake_clob.py` and `sim/fake_market.py` are local stand-ins for the exchange (REST and user WebSocket) and for the market WebSocket. They reproduce:

- heartbeat failures, rejected orders and 429s
- balance and open-order mismatches after a reconnect
- fills across several price levels
- the December 2026 NEX changes: empty book `hash` with `epoch` and `seq`, trades that go from `MATCHED` to `CONFIRMED` or `FAILED`, a 400 on `/data/orders` when `asset_id` comes without `market`, and maintenance windows

They were built from Polymarket's documentation. Passing against them is a good sign, and it doesn't replace a check against the real exchange.

## What's inside

| Path | Content |
|---|---|
| `src/` | Market feed parser, order building and signing (types 0-3, including ERC-7739), amounts, authentication, secrets handling |
| `bench/` | `pm_bench` |
| `sim/` | Exchange and market simulators |
| `tests/` | Selftests of the published modules |
| `parity/` | Signing parity check against the official Polymarket SDKs |
| `results/` | Raw benchmark output, capture script, SDK parity table |

The production engine (order state, reconciliation, liquidation, strategy) is private.

## Security

- This repository never asks for a private key. The benchmark signs with a fixed test key.
- There are no prebuilt binaries. Build from source.
- Before you run any trading bot, this one included, read the code that touches the key and use a wallet that holds only what you can afford to lose.

## License

Apache-2.0. This is engineering software. It comes with no trading strategy and no promise of profit.
