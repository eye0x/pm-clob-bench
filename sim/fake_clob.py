# Fake CLOB on the loopback: REST (balances, tier, open orders) + user WS.
# For order flow also: POST /order, DELETE /order, DELETE /cancel-all,
# POST /v1/heartbeats (UUID chain; wrong id -> 400 with the valid id).
# Optional argv[7], comma-separated: "noopen" (no open order),
# "hbfail=N" (from the N-th heartbeat on: 503), "hbhang=N" (the N-th one hangs
# for 10 s), "hbhangfrom=N" (from the N-th on, all hang), "noevents" (no WS trades),
# "reject=N" (the N-th POST /order -> 400 post-only), "o429=N" (the N-th ->
# 429 with Retry-After 2), "rlstart=N" (order bucket starts at N and goes down), "rw=active|expired|none|bad|fail" (GET /rewards/markets/{cid}; default active:
# 3.5 c, min 20 shares, program started yesterday with no end).
# "wsdrop=S" closes the user WS after S seconds (once) and, with
# "ghost=cancel|fill|extra|fillcancel", first changes the state WITHOUT an event
# (order gone / 2 shares filled / unknown order / +2 YES in the balance): used to test
# reconciliation. With "noopen", /data/orders returns the placed orders.
# "faklevels": FAK SELLs fill on 2 levels (higher price = limit).
# FAK BUY orders: "fakbuy=full|half|none", as below.
# FAK orders (e.g. stop-loss): "fak=full|half|none" (default full: fully filled at the
# limit price; half: half; none: 400 "no orders found to match"). The fill
# arrives on the user WS as a TAKER trade, before the REST response.
# "wsorder": order events like the real CLOB: PLACEMENT on the WS BEFORE the
# REST response to the POST, CANCELLATION 10 ms AFTER the REST response to the DELETE.
# "rw400": /rewards/user* reject signature_type=3 (400), as per the enum 0..2.
# "deadman=T" (default 10): dead-man switch, as documented by Polymarket. The first
# accepted heartbeat arms it; after T s without an accepted one, the next scan
# (every 5 s) disarms it and cancels every open order. Rejected heartbeats do not
# count. A later accepted heartbeat arms it again. Paused during "maint".
# "nopong": the user WS does not answer PING (the subscription is never confirmed).
# POST /order and DELETE answer with the Poly-RateLimit-* headers (order
# bucket: 100 -> down by 1 per order; cancel: 200 -> down by 1; cyclic).
#
# NEX (matching engine from 12/14/2026), always on:
#   MATCHED trades with "transaction_hash":"" and "fee_rate_bps":"0" (deprecated),
#   CONFIRMED as the only final state (no MINED); GET /data/orders with
#   asset_id without market -> 400 "asset_id requires market"; GET /orders and
#   /v1/trade/open-orders reject asset_id/token_id (400); GET
#   /clob-markets/{cid} with "fd" {r,e,to} (r = fakefee); GET /fee-rate ->
#   base_fee 1000 (legacy flag, NOT the rate).
# NEX options:
#   "tradefail"   FAK trades: MATCHED -> FAILED -> CONFIRMED (FAILED is not final).
#   "tradeooo"    FAK trades out of order: CONFIRMED first, MATCHED after.
#   "grpfill=S"   S s after the user WS connects: the two live orders
#                 fill (2 shares) in the SAME settlement group: one trade
#                 id, two events (one per order), then CONFIRMED for each.
#   "orders400=N" from the N-th GET /data/orders on: 400 (unknown state).
#   "orders400once=N" only the N-th GET /data/orders: 400.
#   "nofees"      market without fees: no fd in /clob-markets, FAKs without fees.
#   "maint=T:D"   maintenance window from T to T+D s after startup: POST/DELETE
#                 orders, cancel-all and heartbeat -> 425 (Retry-After 2); user
#                 WS closed (1012) and refused. "maint503": 503 "trading is
#                 disabled" instead of 425. "postonly=S": for S s after the
#                 window, non-post-only orders -> 503 code "post_only_mode".
import asyncio, json, sys, threading, time, uuid, websockets
T0 = time.monotonic()
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
HTTP_PORT, WS_PORT, YES, NO, COND, KEY = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]
OPTS = dict((o.split("=") + [""])[:2] for o in (sys.argv[7].split(",") if len(sys.argv) > 7 and sys.argv[7] else []))
log = open("fake_clob.log", "w", buffering=1)
lock = threading.Lock()
st = {"hb_valid": None, "hb_n": 0, "orders": set(), "placed": 0, "canceled": 0, "cancel_all": 0,
      "detail": {}, "ws_n": 0, "fak": 0, "yes_sold": 0, "no_sold": 0, "col_delta": 0}
WS = {"loop": None, "conns": set()}
st["data_orders_n"] = 0
st["hb_last"] = None   # monotonic time of the last accepted heartbeat (None = dead-man not armed)
DEADMAN = float(OPTS["deadman"] or 10) if "deadman" in OPTS else 0.0
DEADMAN_SCAN = 5.0
M_START, M_LEN = (float(OPTS["maint"].split(":")[0]), float(OPTS["maint"].split(":")[1])) if "maint" in OPTS else (-1.0, 0.0)
def in_maint():
    t = time.monotonic() - T0
    return M_START >= 0 and M_START <= t < M_START + M_LEN
def in_postonly():
    t = time.monotonic() - T0
    return M_START >= 0 and "postonly" in OPTS and M_START + M_LEN <= t < M_START + M_LEN + float(OPTS["postonly"])
def maint_reply(h, path):
    log.write("MAINT %s\n" % path)
    if "maint503" in OPTS: return send(h, 503, {"error": "trading is disabled"})
    return send(h, 425, {"error": "matching engine restarting"}, None, 2)
def order_ev(kind, oid, d):
    return {"event_type": "order", "type": kind, "id": oid, "owner": KEY, "market": COND,
            "asset_id": d["asset_id"], "side": d["side"], "original_size": d["original_size"],
            "size_matched": "0", "price": d["price"], "status": "CANCELED" if kind == "CANCELLATION" else "LIVE",
            "timestamp": str(int(time.time() * 1000))}
def ws_push(msg):   # from the HTTP thread to the open user WS connections
    loop = WS["loop"]
    if loop is None: return
    for c in list(WS["conns"]):
        asyncio.run_coroutine_threadsafe(c.send(json.dumps(msg)), loop).result(2)
def fmt6(x): s = "%.6f" % x; return s.rstrip("0").rstrip(".")
def send(h, code, body, rl=None, retry_after=None):
    b = json.dumps(body).encode()
    h.send_response(code); h.send_header("Content-Type", "application/json")
    if retry_after is not None: h.send_header("Retry-After", str(retry_after))
    if rl is not None:
        h.send_header("Poly-RateLimit-Remaining", str(rl)); h.send_header("Poly-RateLimit-Reset", str(int(time.time()) + 10))
        h.send_header("Poly-RateLimit-Tier", "bronze")
    h.send_header("Content-Length", str(len(b))); h.end_headers(); h.wfile.write(b)
def rewards(cid):
    mode = OPTS.get("rw", "active")
    now_ms = int(time.time() * 1000)
    base = {"condition_id": cid, "question": "fake?", "rewards_max_spread": 3.5, "rewards_min_size": 20,
            "market_competitiveness": 1.0, "tokens": [{"token_id": YES, "outcome": "Yes"}, {"token_id": NO, "outcome": "No"}],
            "rewards_config": [{"asset_address": "0xC011a7E12a19f7B1f670d46F03B03f3342E82DFB",
                                "start_date": now_ms - 86400000, "end_date": None, "rate_per_day": 25}]}
    if mode == "none": return {"data": [], "next_cursor": "LTE="}
    if mode == "expired": base["rewards_config"][0].update(start_date="2026-07-01", end_date="2026-07-31")
    if mode == "bad": base["rewards_max_spread"] = 0
    return {"data": [base], "next_cursor": "LTE="}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query)
        log.write("GET %s poly_sig=%s\n" % (self.path, "POLY_SIGNATURE" in self.headers))
        if u.path.startswith("/rewards/markets/"):
            log.write("REWARDS %s\n" % u.path)
            if OPTS.get("rw") == "fail": return send(self, 500, {"error": "boom"})
            return send(self, 200, rewards(u.path.rsplit("/", 1)[1]))
        if u.path in ("/rewards/user", "/rewards/user/percentages"):
            log.write("REWARDS-USER %s\n" % self.path)
            if "rw400" in OPTS and q.get("signature_type") == ["3"]:
                return send(self, 400, {"error": "invalid signature_type"})
            if u.path == "/rewards/user/percentages":
                return send(self, 200, {COND: 12.5, "0x" + "ee" * 32: 3})
            day = q.get("date", [""])[0]
            return send(self, 200, {"limit": 100, "count": 2, "next_cursor": "LTE=", "data": [
                {"date": day + "T00:00:00Z", "condition_id": COND, "asset_address": "0xC011", "maker_address": "x",
                 "earnings": 0.123456 if day == time.strftime("%Y-%m-%d", time.gmtime()) else 0.5, "asset_rate": 1},
                {"date": day + "T00:00:00Z", "condition_id": "0x" + "ee" * 32, "earnings": 9.0}]})
        if u.path == "/balance-allowance/update":
            log.write("UPDATE %s POLY_ADDRESS=%s\n" % (u.query, self.headers.get("POLY_ADDRESS")))
            body = {}
        elif u.path == "/balance-allowance":
            tok = q.get("token_id", [""])[0]
            bal = {"CONDITIONAL" + YES: str(3000000 + int(st.get("yes_extra", 0) * 1e6) - st["yes_sold"]),
                   "CONDITIONAL" + NO: str(1000000 - st["no_sold"])}.get(q["asset_type"][0] + tok,
                                                                        str(250000000 + st["col_delta"]))
            body = {"balance": bal, "allowances": {}}
        elif u.path == "/v1/user/rate-limit-tier":
            body = {"tier": "bronze", "period": 30, "tier_details": {"order_rate_per_sec": 10, "order_burst": 20,
                    "cancel_rate_per_sec": 30, "cancel_burst": 40, "allow_negative": False}}
        elif u.path.startswith("/clob-markets/"):
            body = {"c": u.path.rsplit("/", 1)[1], "t": [{"t": YES, "o": "Yes"}, {"t": NO, "o": "No"}],
                    "mts": 0.01, "mos": 5, "mbf": 1000, "tbf": 1000}
            if "nofees" not in OPTS: body["fd"] = {"r": float(OPTS.get("fakefee", "0.05")), "e": 1, "to": True}
            else: body["mbf"] = body["tbf"] = 0
            log.write("CLOB-MARKETS fd=%s\n" % body.get("fd"))
        elif u.path == "/fee-rate":
            body = {"base_fee": 0 if "nofees" in OPTS else 1000}   # legacy flag, never the rate
        elif u.path in ("/orders", "/v1/trade/open-orders") and ("asset_id" in q or "token_id" in q):
            return send(self, 400, {"error": "asset_id/token_id filter is not supported"})
        elif u.path == "/data/orders" and "asset_id" in q and "market" not in q:
            log.write("DATA/ORDERS 400 asset_id without market\n")
            return send(self, 400, {"error": "asset_id requires market"})
        elif u.path == "/data/orders" and (("orders400" in OPTS and st["data_orders_n"] + 1 >= int(OPTS["orders400"])) or
                                           ("orders400once" in OPTS and st["data_orders_n"] + 1 == int(OPTS["orders400once"]))):
            with lock: st["data_orders_n"] += 1; n = st["data_orders_n"]
            log.write("DATA/ORDERS 400 n=%d\n" % n)
            return send(self, 400, {"error": "invalid market"})
        elif u.path == "/data/orders" and "noopen" in OPTS:
            with lock: st["data_orders_n"] += 1
            with lock:
                data = [dict(d, id=k) for k, d in st["detail"].items()]
            log.write("DATA/ORDERS %d\n" % len(data))
            body = {"data": data, "next_cursor": "LTE="}
        elif u.path == "/data/orders":
            with lock: st["data_orders_n"] += 1
            body = {"data": [{"id": "0x" + "ab" * 32, "status": "LIVE", "market": COND, "asset_id": YES, "side": "BUY",
                              "original_size": "10", "size_matched": "2.5", "price": "0.45", "order_type": "GTC",
                              "created_at": 1765899000}], "next_cursor": "LTE="}
        else:
            self.send_response(404); self.end_headers(); return
        b = json.dumps(body).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")
    def do_POST(self):
        u = urlparse(self.path); b = self.body()
        if in_maint() and u.path in ("/v1/heartbeats", "/order", "/orders"):
            return maint_reply(self, u.path)
        if (in_postonly() and u.path == "/order" and not b.get("postOnly")):
            log.write("POST-ONLY MODE reject %s\n" % b.get("orderType"))
            return send(self, 503, {"success": False, "errorMsg": "post only mode", "code": "post_only_mode"})
        if u.path == "/v1/heartbeats":
            got = b.get("heartbeat_id")
            with lock:
                st["hb_n"] += 1; n = st["hb_n"]
            if ("hbhang" in OPTS and n == int(OPTS["hbhang"])) or ("hbhangfrom" in OPTS and n >= int(OPTS["hbhangfrom"])):
                log.write("HB n=%d HUNG\n" % n); time.sleep(10)
            with lock:
                log.write("HB n=%d t=%.3f id=%r valid=%r poly=%s\n" % (n, time.time(), got, st["hb_valid"], self.headers.get("POLY_ADDRESS")))
                if "hbfail" in OPTS and n >= int(OPTS["hbfail"]):
                    return send(self, 503, {"error": "unavailable"})
                if got == "" or got == st["hb_valid"]:
                    st["hb_valid"] = str(uuid.uuid4()); st["hb_last"] = time.monotonic()
                    return send(self, 200, {"heartbeat_id": st["hb_valid"]})
                return send(self, 400, {"heartbeat_id": st["hb_valid"] or "", "error_msg": "Invalid Heartbeat ID"})
        if u.path == "/order" and b.get("orderType") == "FAK":
            o = b.get("order", {})
            mk, tk = int(o.get("makerAmount", 0)), int(o.get("takerAmount", 1))
            sell = o.get("side") == "SELL"
            mode = OPTS.get("fak", "full") if sell else OPTS.get("fakbuy", "full")
            shares = mk if sell else tk
            px = (tk / mk) if sell else (mk / tk)
            oid = "0x" + uuid.uuid4().hex + uuid.uuid4().hex
            with lock:
                st["fak"] += 1; n = st["fak"]
            log.write("FAK n=%d side=%s size=%s px=%.4f postOnly=%s sigType=%s mode=%s\n" % (
                n, o.get("side"), fmt6(shares / 1e6), px, b.get("postOnly"), o.get("signatureType"), mode))
            if mode == "none":
                return send(self, 400, {"success": False, "errorMsg": "no orders found to match with FAK order",
                                        "orderID": "", "status": ""}, 50)
            fill = shares if mode == "full" else (shares // 2) // 10000 * 10000
            if "nofees" in OPTS: OPTS["fakefee"] = "0"
            # Balances net of the taker fee: fee = q x rate x p x (1-p) ("fakefee=R", default 0.05).
            rate = float(OPTS.get("fakefee", "0.05")); pr = round(px, 2)
            # "faklevels": SELL filled on 2 levels (half at the limit, half 1 tick above),
            # top-level "price" = limit (like the real CLOB), maker_orders with the real prices.
            levels = [(fill, pr)]
            if sell and "faklevels" in OPTS and fill >= 20000:
                h = fill // 2 // 10000 * 10000
                levels = [(h, round(pr + 0.01, 2)), (fill - h, pr)]
            with lock:
                k = "yes_sold" if o.get("tokenId") == YES else "no_sold"
                fee = sum(q * rate * p_ * (1 - p_) for q, p_ in levels)
                pr = sum(q * p_ for q, p_ in levels) / fill if fill else pr
                if sell:
                    st[k] += fill
                    st["col_delta"] += int(round(fill * pr - fee))
                else:   # BUY: more shares, less USDC (notional + fee in USDC)
                    st[k] -= fill
                    st["col_delta"] -= int(round(fill * pr + fee))
            tr = {"event_type": "trade", "type": "TRADE", "id": "fak-trade-%d" % n, "market": COND,
                  "asset_id": o.get("tokenId"), "side": o.get("side"), "size": fmt6(fill / 1e6),
                  "price": "%.2f" % px, "status": "MATCHED", "owner": KEY, "trade_owner": KEY,
                  "trader_side": "TAKER", "taker_order_id": oid, "timestamp": str(int(time.time() * 1000)),
                  "fee_rate_bps": "0", "transaction_hash": "",   # NEX: fee_rate_bps deprecated, empty hash on MATCHED
                  "maker_orders": [{"order_id": "0x" + "%064x" % (i + 1), "owner": "other", "matched_amount": fmt6(q / 1e6),
                                    "price": "%.2f" % p_, "asset_id": o.get("tokenId"),
                                    "side": "BUY" if sell else "SELL"} for i, (q, p_) in enumerate(levels)]}
            conf = dict(tr, status="CONFIRMED", transaction_hash="0x" + uuid.uuid4().hex * 2)
            if "tradeooo" in OPTS:      # out of order: the final one arrives first
                ws_push(conf)
                threading.Timer(0.3, ws_push, [tr]).start()
            elif "tradefail" in OPTS:   # MATCHED -> FAILED -> CONFIRMED
                ws_push(tr)
                threading.Timer(0.25, ws_push, [dict(tr, status="FAILED")]).start()
                threading.Timer(0.5, ws_push, [conf]).start()
            else:
                ws_push(tr)
                threading.Timer(0.5, ws_push, [conf]).start()
            time.sleep(0.002)
            return send(self, 200, {"success": True, "errorMsg": "", "orderID": oid, "status": "matched",
                                    "makingAmount": fmt6(fill / 1e6), "takingAmount": fmt6(fill * px / 1e6)}, 50)
        if u.path == "/order":
            o = b.get("order", {})
            oid = "0x" + uuid.uuid4().hex + uuid.uuid4().hex
            with lock:
                st["orders"].add(oid); st["placed"] += 1
                mk, tk = int(o.get("makerAmount", 0)), int(o.get("takerAmount", 1))
                st["detail"][oid] = {"status": "LIVE", "market": COND, "asset_id": o.get("tokenId"), "side": o.get("side"),
                                     "original_size": fmt6(tk / 1e6), "size_matched": "0", "price": fmt6(mk / tk),
                                     "order_type": "GTC", "created_at": int(time.time())}
                log.write("ORDER side=%s sigType=%s maker=%s signer=%s postOnly=%s type=%s owner_ok=%s sig_len=%d\n" % (
                    o.get("side"), o.get("signatureType"), o.get("maker"), o.get("signer"), b.get("postOnly"),
                    b.get("orderType"), b.get("owner") == KEY, len(o.get("signature", ""))))
                rl = (int(OPTS["rlstart"]) - st["placed"]) if "rlstart" in OPTS else 100 - st["placed"] % 100
                reject = "reject" in OPTS and st["placed"] == int(OPTS["reject"])
                r429 = "o429" in OPTS and st["placed"] == int(OPTS["o429"])
                if r429 or reject: st["orders"].discard(oid); st["detail"].pop(oid, None)
            if "wsorder" in OPTS and not (r429 or reject):
                ws_push(order_ev("PLACEMENT", oid, st["detail"][oid]))
            time.sleep(0.002)   # simulated RTT
            if r429:
                return send(self, 429, {"error": "Too Many Requests"}, 0, 2)
            if reject:
                return send(self, 400, {"success": False, "errorMsg": "invalid post-only order: order crosses book",
                                        "orderID": "", "status": ""}, rl)
            return send(self, 200, {"success": True, "errorMsg": "", "orderID": oid, "status": "live"}, rl)
        send(self, 404, {"error": "not found"})
    def do_DELETE(self):
        u = urlparse(self.path); b = self.body()
        if in_maint() and u.path in ("/order", "/orders", "/cancel-all"):
            return maint_reply(self, u.path)
        with lock:
            if u.path == "/order":
                oid = b.get("orderID", ""); st["canceled"] += 1
                ok = oid in st["orders"]; st["orders"].discard(oid); d = st["detail"].pop(oid, None)
                if ok and d and "wsorder" in OPTS:
                    threading.Timer(0.01, ws_push, [order_ev("CANCELLATION", oid, d)]).start()
                log.write("CANCEL %s %s\n" % (oid[:12], "ok" if ok else "unknown"))
                return send(self, 200, {"canceled": [oid] if ok else [], "not_canceled": {} if ok else {oid: "order not found"}},
                            200 - st["canceled"] % 200)
            if u.path == "/cancel-all":
                ids = sorted(st["orders"]); st["orders"].clear(); st["detail"].clear(); st["cancel_all"] += 1
                log.write("CANCEL-ALL %d orders\n" % len(ids))
                return send(self, 200, {"canceled": ids, "not_canceled": {}})
        send(self, 404, {"error": "not found"})
def deadman_scan():
    while True:
        time.sleep(DEADMAN_SCAN)
        with lock:
            if st["hb_last"] is None: continue
            if in_maint(): st["hb_last"] = time.monotonic(); continue
            idle = time.monotonic() - st["hb_last"]
            if idle < DEADMAN: continue
            st["hb_last"] = None
            gone = list(st["detail"].items())
            st["orders"].clear(); st["detail"].clear()
            log.write("DEADMAN no accepted heartbeat for %.1f s: %d orders canceled\n" % (idle, len(gone)))
        if "wsorder" in OPTS:
            for oid, d in gone:
                try: ws_push(order_ev("CANCELLATION", oid, d))
                except Exception: pass   # the client is usually gone by now
if DEADMAN > 0: threading.Thread(target=deadman_scan, daemon=True).start()
threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", HTTP_PORT), H).serve_forever, daemon=True).start()
def grp_fill():
    # NEX settlement group: one trade id for all makers, one event for
    # each of our orders; balances and size_matched updated.
    with lock:
        ids = sorted(st["detail"])[:2]
        evs = []
        tid = "grp-" + uuid.uuid4().hex[:12]
        for oid in ids:
            d = st["detail"][oid]
            q = 2.0; p = float(d["price"])
            d["size_matched"] = fmt6(float(d["size_matched"]) + q)
            k = "yes_sold" if d["asset_id"] == YES else "no_sold"
            st[k] -= int(q * 1e6); st["col_delta"] -= int(round(q * p * 1e6))
            evs.append({"event_type": "trade", "type": "TRADE", "id": tid, "market": COND, "asset_id": d["asset_id"],
                        "side": "SELL", "size": "2", "price": d["price"], "status": "MATCHED", "owner": "other",
                        "trade_owner": "other", "trader_side": "MAKER", "taker_order_id": "0x" + "fa" * 32,
                        "transaction_hash": "", "fee_rate_bps": "0", "timestamp": str(int(time.time() * 1000)),
                        "maker_orders": [{"order_id": oid, "owner": KEY, "matched_amount": "2", "price": d["price"],
                                          "asset_id": d["asset_id"], "side": d["side"], "outcome_index": 0}]})
        log.write("GRPFILL %s orders=%d\n" % (tid, len(evs)))
    for e in evs: ws_push(e)
    for e in evs: threading.Timer(0.5, ws_push, [dict(e, status="CONFIRMED", transaction_hash="0x" + "ab" * 32)]).start()

async def user(ws):
    if in_maint():
        log.write("WS-USER refused (maintenance)\n")
        await ws.close(code=1012, reason="maintenance")
        return
    sub = json.loads(await ws.recv())
    WS["loop"] = asyncio.get_running_loop(); WS["conns"].add(ws)
    log.write("SUB type=%s auth_keys=%s markets=%s\n" % (sub.get("type"), sorted(sub.get("auth", {}).keys()), sub.get("markets")))
    await asyncio.sleep(1.5)
    if "noevents" not in OPTS: await ws.send(json.dumps({"event_type": "trade", "type": "TRADE", "id": "trade-1", "market": COND, "asset_id": YES,
        "side": "SELL", "size": "2", "price": "0.50", "status": "CONFIRMED", "owner": "x", "trade_owner": "x",
        "trader_side": "MAKER", "taker_order_id": "0xt", "timestamp": "1765900000001",
        "maker_orders": [{"order_id": "0x" + "cd" * 32, "owner": KEY, "matched_amount": "2", "price": "0.50",
                          "asset_id": YES, "side": "BUY", "outcome_index": 0}]}))
    with lock:
        st["ws_n"] += 1; first = st["ws_n"] == 1
    if first and "grpfill" in OPTS:
        threading.Timer(float(OPTS["grpfill"]), grp_fill).start()
    if M_START >= 0:
        async def maint_close():
            while not in_maint():
                await asyncio.sleep(0.1)
                if time.monotonic() - T0 > M_START + M_LEN: return
            log.write("WS-USER closed (maintenance)\n")
            await ws.close(code=1012, reason="maintenance")
        asyncio.ensure_future(maint_close())
    if first and "wsdrop" in OPTS:
        async def drop():
            await asyncio.sleep(float(OPTS["wsdrop"]))
            with lock:
                g = OPTS.get("ghost", ""); ids = sorted(st["detail"])
                if g == "cancel" and ids:
                    st["detail"].pop(ids[0]); st["orders"].discard(ids[0])
                elif g == "fill" and ids:
                    st["detail"][ids[0]]["size_matched"] = "2"
                elif g == "fillcancel":   # fill of 2 YES on an order that then vanished: only the balance shows it
                    st["yes_extra"] = 2.0
                elif g == "extra":
                    st["detail"]["0x" + "ee" * 32] = {"status": "LIVE", "market": COND, "asset_id": YES, "side": "BUY",
                                                    "original_size": "7", "size_matched": "0", "price": "0.1",
                                                    "order_type": "GTC", "created_at": 1}
                log.write("WSDROP ghost=%s orders=%d\n" % (g, len(st["detail"])))
            await ws.close()
        asyncio.ensure_future(drop())
    try:
        async for m in ws:
            if m == "PING" and "nopong" not in OPTS: await ws.send("PONG")
    except websockets.ConnectionClosed:
        pass
    finally:
        WS["conns"].discard(ws)
async def main():
    async with websockets.serve(user, "127.0.0.1", WS_PORT):
        await asyncio.Future()
asyncio.run(main())
