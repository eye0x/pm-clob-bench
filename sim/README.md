# sim

Local stand-ins for the Polymarket exchange. They listen on 127.0.0.1 only and never contact the real venue.

Requirements: Python 3.10+ and `pip install websockets`.

## fake_market.py: market WebSocket

```bash
python3 sim/fake_market.py PORT ASSET_ID CONDITION_ID
```

It sends a `book` snapshot on subscribe, then a `price_change` every 150 ms. The default format is the post-NEX one: empty `hash`, plus `epoch` and `seq`. Environment variables switch on the failure modes: `FAKE_STATIC`, `FAKE_LEGACY`, `FAKE_SNAP_NOSEQ`, `FAKE_GAP=N`, `FAKE_EPOCH=N`, `FAKE_MAINT=T:D`. The header of the file describes each one.

## fake_clob.py: REST and user WebSocket

```bash
python3 sim/fake_clob.py HTTP_PORT WS_PORT YES_TOKEN NO_TOKEN CONDITION_ID API_KEY [OPTIONS]
```

`OPTIONS` is a comma-separated list, for example `hbfail=5,o429=3,maint=20:10`. The header of the file lists all of them: heartbeat failures and hangs, rejected orders, 429s, ghost state after a WebSocket drop, multi-level FAK fills, trade status sequences, `/data/orders` 400s and maintenance windows.

### Dead-man drill

`deadman=10` cancels every open order when heartbeats stop, following the documented behavior of the real exchange: a 10-second timeout, checked every 5 seconds. Add `noopen` so that `/data/orders` returns the orders your bot placed.

```bash
python3 sim/fake_clob.py 9001 9002 YES_TOKEN NO_TOKEN CONDITION_ID API_KEY noopen,deadman=10
# start your bot against it, then:
python3 sim/kill_drill.py 9001 CONDITION_ID BOT_PID
```

`kill_drill.py` sends `kill -9` to the bot and prints the open orders until they reach zero. On the real exchange the cancellation is best-effort, so treat this as a test of your setup and not as a guarantee.

Every request is logged to `fake_clob.log` in the current directory. Log lines show methods, paths, sizes and statuses. They never show secrets.

Use only synthetic ids and test keys with the simulators.
