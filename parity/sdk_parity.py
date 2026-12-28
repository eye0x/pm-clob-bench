#!/usr/bin/env python3
"""Byte-for-byte signing parity against the official Polymarket SDKs.

For every case (protocol v1 / v2, BUY / SELL, signature type 0 / 3) it compares
three values produced by this repository's signer (build/pm_parity_sign) with
the same values produced by two official SDKs:

  A  py-clob-client-v2 1.2.3   ExchangeOrderBuilderV2 (domain_version 2 or 3)
  B  polymarket-client 0.24.0  create_unsigned_order path: build_order_typed_data
                               + sign_typed_data + build_order_signature
                               + wrap_deposit_wallet_signature (OWNER)

  domain separator  EIP-712 domain of the exchange
  order hash        EIP-712 hash of the Order struct (the CLOB orderID)
  signature         exactly what goes into the POST /order body
                    (65 bytes for type 0, 65 + ERC-7739 trailer for type 3)

Ids are synthetic. The key is Hardhat #0: public, test only, never with funds.

  pip install py-clob-client-v2==1.2.3 polymarket-client==0.24.0
  make parity          # or: python3 parity/sdk_parity.py build/pm_parity_sign
"""
import subprocess
import sys

from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_utils import keccak

# --- SDK A -------------------------------------------------------------------
from py_clob_client_v2.config import get_contract_config
from py_clob_client_v2.order_utils.exchange_order_builder_v2 import ExchangeOrderBuilderV2
from py_clob_client_v2.order_utils.model.order_data_v2 import OrderDataV2
from py_clob_client_v2.order_utils.model.side import Side
from py_clob_client_v2.order_utils.model.signature_type_v2 import SignatureTypeV2
from py_clob_client_v2.signer import Signer

# --- SDK B -------------------------------------------------------------------
from polymarket.environments import PRODUCTION
from polymarket._internal.actions.orders.context import resolve_order_exchange_address
from polymarket._internal.actions.orders.typed_data import (
    _app_domain_separator,
    _build_standard_typed_data,
    build_order_signature,
    build_order_typed_data,
)
from polymarket._internal.actions.orders.types import UnsignedOrder
from polymarket._internal.protocol import is_v2_position_id
from polymarket._internal.wallet import wrap_deposit_wallet_signature

KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"   # Hardhat #0
EOA = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
DEPOSIT_WALLET = "0xBc0fF067b7740Eff76C1ca93c875Ba6B890d6B50"   # beacon deposit wallet of EOA
ZERO32 = "0x" + "00" * 32
BUILDER = "0x" + "ab" * 32
CHAIN_ID = 137

# Protocol v1 token: the example token id of the py-clob-client README.
TOKEN_V1 = "71321045679252212594626385532706912750332728571942532289631379312455583992563"
# Protocol v2 position id, synthetic: module 1, bits 40..103 zero, outcome 0.
TOKEN_V2 = str((0x01 << 248) | (0x5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A << 104) | (0x1234 << 8) | 0)


def hash_typed(typed):
    m = encode_typed_data(full_message=typed)
    return keccak(b"\x19" + m.version + m.header + m.body)


def cases():
    out = []
    n = 0
    for proto, ex, neg in (("v1", "ctf", False), ("v1", "negrisk", True), ("v2", "v3", False)):
        token = TOKEN_V1 if proto == "v1" else TOKEN_V2
        for side in ("BUY", "SELL"):
            for typ in (0, 3):
                n += 1
                maker = signer = EOA if typ == 0 else DEPOSIT_WALLET
                if side == "BUY":   # 20 shares at 0.50
                    mk, tk = 10_000_000, 20_000_000
                else:               # 20 shares at 0.52
                    mk, tk = 20_000_000, 10_400_000
                out.append(dict(id="c%02d" % n, proto=proto, ex=ex, neg=neg, side=side, type=typ,
                                salt=1_000_003 * n + 17, maker=maker, signer=signer, token=token,
                                mk=mk, tk=tk, ts=1_765_900_000_000 + n, meta=ZERO32,
                                builder=ZERO32 if side == "BUY" else BUILDER))
    return out


def sdk_a(c):
    cfg = get_contract_config(CHAIN_ID)
    version = 3 if c["proto"] == "v2" else 2
    exchange = cfg.exchange_v3 if version == 3 else (cfg.neg_risk_exchange_v2 if c["neg"] else cfg.exchange_v2)
    b = ExchangeOrderBuilderV2(exchange, CHAIN_ID, Signer(KEY, CHAIN_ID),
                               generate_salt=lambda: str(c["salt"]), domain_version=str(version))
    order = b.build_order(OrderDataV2(
        maker=c["maker"], tokenId=c["token"], makerAmount=str(c["mk"]), takerAmount=str(c["tk"]),
        side=Side.BUY if c["side"] == "BUY" else Side.SELL, signer=c["signer"],
        signatureType=SignatureTypeV2(c["type"]), timestamp=str(c["ts"]),
        metadata=c["meta"], builder=c["builder"]))
    typed = b.build_order_typed_data(order)
    return "0x" + b.app_domain_separator.hex(), "0x" + hash_typed(typed).hex(), b.build_order_signature(typed)


def sdk_b(c):
    cfg = PRODUCTION._config
    exchange = resolve_order_exchange_address(cfg, asset_id=c["token"], neg_risk=c["neg"])
    version = "3" if is_v2_position_id(c["token"]) else "2"
    u = UnsignedOrder(chain_id=CHAIN_ID, builder=c["builder"], exchange_address=exchange, expiration=0,
                      maker=c["maker"], maker_amount=c["mk"], metadata=c["meta"], order_type="GTC",
                      salt=c["salt"], side=c["side"], signature_type=c["type"], signer=c["signer"],
                      taker_amount=c["tk"], timestamp=c["ts"], token_id=c["token"], protocol_version=version)
    signed = Account.from_key(KEY).sign_typed_data(full_message=build_order_typed_data(u))
    raw = signed.signature.hex()
    raw = raw if raw.startswith("0x") else "0x" + raw
    sig = wrap_deposit_wallet_signature(signer=EOA, signer_type="OWNER", signature=build_order_signature(u, raw))
    order_hash = hash_typed(_build_standard_typed_data(u, protocol_version=version))
    return _app_domain_separator(u, protocol_version=version), "0x" + order_hash.hex(), sig


def first_diff(a, b):
    a, b = a.lower(), b.lower()
    if a == b:
        return None
    for i in range(min(len(a), len(b))):
        if a[i] != b[i]:
            return max(0, (i - 2) // 2)   # byte index after "0x"
    return min(len(a), len(b)) // 2


def short(h):
    return h[:10] + "…" + h[-8:]


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "build/pm_parity_sign"
    cs = cases()
    assert not is_v2_position_id(TOKEN_V1) and is_v2_position_id(TOKEN_V2)
    lines = "\n".join("%s %s %s %d %d %s %s %s %d %d %d %s %s" % (
        c["id"], c["ex"], c["side"], c["type"], c["salt"], c["maker"], c["signer"], c["token"],
        c["mk"], c["tk"], c["ts"], c["meta"], c["builder"]) for c in cs) + "\n"
    run = subprocess.run([binary], input=lines, capture_output=True, text=True)
    if run.returncode != 0:
        sys.stderr.write(run.stderr + run.stdout)
        sys.exit("pm_parity_sign failed")
    ours = {l.split()[0]: l.split()[1:] for l in run.stdout.splitlines() if l.strip()}

    print("| Case | Protocol | Exchange | Side | Type | Domain separator | Order hash | Signature (bytes) | vs SDK A | vs SDK B |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    fails = 0
    for c in cs:
        mine = ours[c["id"]]
        res = []
        for ref in (sdk_a(c), sdk_b(c)):
            diffs = [(name, first_diff(m, r)) for name, m, r in zip(("ds", "hash", "sig"), mine, ref)]
            bad = [(n, d) for n, d in diffs if d is not None]
            res.append("identical" if not bad else "DIFF " + ", ".join("%s@byte %d" % (n, d) for n, d in bad))
            fails += bool(bad)
        sig_bytes = (len(mine[2]) - 2) // 2
        print("| %s | %s | %s | %s | %d | `%s` | `%s` | `%s` (%d) | %s | %s |" % (
            c["id"], c["proto"], {"ctf": "CtfExchange", "negrisk": "NegRiskCtfExchange", "v3": "ExchangeV3"}[c["ex"]],
            c["side"], c["type"], short(mine[0]), short(mine[1]), short(mine[2]), sig_bytes, res[0], res[1]))
    print()
    print("Full values (this repository; identical rows match both SDKs byte for byte):")
    print()
    for c in cs:
        ds, h, sig = ours[c["id"]]
        print("%s ds=%s\n    hash=%s\n    sig=%s" % (c["id"], ds, h, sig))
    print()
    if fails:
        print("FAIL: %d comparisons differ" % fails)
        sys.exit(1)
    print("ALL OK: %d cases x 2 SDKs x 3 values identical" % len(cs))


if __name__ == "__main__":
    main()
