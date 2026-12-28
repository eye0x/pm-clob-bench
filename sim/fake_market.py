# Fake WebSocket server for the market channel (loopback only, for tests of a client).
#
# NEX format (default, as after the 12/29/2026 window): "hash" always
# "" (the key stays), "epoch" (publisher UUID) and "seq" (JSON integer) on the
# book message and on every price_changes[] entry. seq is per asset, contiguous
# within an epoch; the snapshot carries the seq of the last change included.
#
# Environment variables:
#   FAKE_STATIC=1        frozen book (no price_change), for tests where
#                        orders must stay live (reconciliation).
#   FAKE_LEGACY=1        pre-NEX format: hash filled in, no epoch/seq.
#   FAKE_SNAP_NOSEQ=1    the FIRST snapshot of every connection has no
#                        epoch/seq (rollout: "accept snapshots without these
#                        fields"); those after a resubscription have them.
#   FAKE_GAP=N           every N changes skips one seq number (lost change):
#                        the client must resubscribe and wait for the snapshot.
#   FAKE_EPOCH=N         after N changes the publisher "restarts": new epoch, seq
#                        from 1, no spontaneous snapshot.
#   FAKE_MAINT=T:D       maintenance window: T s after startup it closes
#                        all connections (1012) and refuses new ones for D s;
#                        on reopening, new epoch and the book starts over.
import asyncio, json, os, sys, time, uuid, websockets
STATIC = os.environ.get("FAKE_STATIC") == "1"
LEGACY = os.environ.get("FAKE_LEGACY") == "1"
SNAP_NOSEQ = os.environ.get("FAKE_SNAP_NOSEQ") == "1"
GAP = int(os.environ.get("FAKE_GAP", "0") or 0)
EPOCH_AFTER = int(os.environ.get("FAKE_EPOCH", "0") or 0)
MAINT = os.environ.get("FAKE_MAINT", "")
ASSET = sys.argv[2]; COND = sys.argv[3]; PORT = int(sys.argv[1])
T0 = time.monotonic()
M_START, M_LEN = (float(MAINT.split(":")[0]), float(MAINT.split(":")[1])) if MAINT else (-1.0, 0.0)
PUB = {"epoch": str(uuid.uuid4()), "maint_epoch_done": False}
def in_maint():
    t = time.monotonic() - T0
    return M_START >= 0 and M_START <= t < M_START + M_LEN
def log(*a): print("[fake_market]", *a, file=sys.stderr, flush=True)
def px(t): return "0.%02d" % t
async def handler(ws):
    if in_maint():
        await ws.close(code=1012, reason="maintenance")
        return
    if M_START >= 0 and time.monotonic() - T0 >= M_START + M_LEN and not PUB["maint_epoch_done"]:
        PUB["maint_epoch_done"] = True
        PUB["epoch"] = str(uuid.uuid4())   # the publisher restarted with the maintenance
        log("after maintenance: new epoch")
    st = {"mid": 50, "bids": {50 - i: 20 + i for i in range(1, 7)}, "asks": {50 + i: 20 + i for i in range(1, 7)},
          "seq": 0, "nchg": 0, "snaps": 0}
    def seqf(d, seq):
        if not LEGACY:
            d["epoch"] = PUB["epoch"]; d["seq"] = seq
        return d
    async def snapshot():
        st["snaps"] += 1
        msg = {"event_type": "book", "asset_id": ASSET, "market": COND,
            "bids": [{"price": px(p), "size": str(q)} for p, q in sorted(st["bids"].items())],
            "asks": [{"price": px(p), "size": str(q)} for p, q in sorted(st["asks"].items(), reverse=True)],
            "timestamp": "1765900000000", "hash": "0x1" if LEGACY else ""}
        if not (SNAP_NOSEQ and st["snaps"] == 1): seqf(msg, st["seq"])
        await ws.send(json.dumps(msg))
    async def change(side, p, q):
        book = st["bids"] if side == "BUY" else st["asks"]
        if q == 0: book.pop(p, None)
        else: book[p] = q
        st["nchg"] += 1
        if EPOCH_AFTER and st["nchg"] % EPOCH_AFTER == 0:
            PUB["epoch"] = str(uuid.uuid4()); st["seq"] = 0
            log("publisher restarted: new epoch")
        st["seq"] += 1
        if GAP and st["nchg"] % GAP == 0:
            st["seq"] += 1                     # a number never sent
            log("simulated seq gap")
        ent = {"asset_id": ASSET, "price": px(p), "size": str(q), "side": side, "hash": "0xh" if LEGACY else "",
               "best_bid": px(max(st["bids"])), "best_ask": px(min(st["asks"]))}
        await ws.send(json.dumps({"event_type": "price_change", "market": COND, "timestamp": "1765900000001",
            "price_changes": [seqf(ent, st["seq"])]}))
    async def reader():
        try:
            async for m in ws:
                if m == "PING": await ws.send("PONG")
                elif '"unsubscribe"' in m: log("unsubscribe")
                else:
                    log("subscribe: snapshot")
                    await snapshot()            # (re)subscription: fresh snapshot
        except websockets.ConnectionClosed:
            pass
    await ws.recv()
    await snapshot()
    task = asyncio.ensure_future(reader())
    k = 0
    try:
        while True:
            await asyncio.sleep(0.15)
            if in_maint():
                log("maintenance: closing connection")
                await ws.close(code=1012, reason="maintenance")
                break
            if STATIC: continue
            k += 1
            mid = st["mid"]
            if (k // 4) % 2 == 0:
                await change("SELL", mid + 1, 0); await change("BUY", mid, 25); st["mid"] = mid + 1
            else:
                await change("BUY", mid - 1, 0); await change("SELL", mid, 25); st["mid"] = mid - 1
    except websockets.ConnectionClosed:
        pass
    task.cancel()
async def main():
    async with websockets.serve(handler, "127.0.0.1", PORT):
        await asyncio.Future()
asyncio.run(main())
