# Dead-man drill against fake_clob.py (local simulator only).
#   python3 sim/kill_drill.py HTTP_PORT CONDITION_ID BOT_PID
# Sends SIGKILL to the bot, then polls GET /data/orders on 127.0.0.1 and prints
# every change in the number of open orders. fake_clob.py needs "noopen,deadman=10".
# Exit code: 0 = all orders canceled, 1 = still open after 30 s, 2 = bad setup.
import json, os, signal, sys, time, urllib.request
if len(sys.argv) != 4: sys.exit("usage: kill_drill.py HTTP_PORT CONDITION_ID BOT_PID")
PORT, COND, PID = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
URL = "http://127.0.0.1:%d/data/orders?market=%s" % (PORT, COND)
def open_orders():
    with urllib.request.urlopen(URL, timeout=2) as r: return len(json.load(r)["data"])
def alive():
    try: os.kill(PID, 0)
    except ProcessLookupError: return False
    try: return open("/proc/%d/stat" % PID).read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError: return True
def setup_error(m): print("setup error: " + m); sys.exit(2)
def line(when, what, n): print("%-11s%-28sopen orders: %d" % (when, what, n))
print("dead-man drill on a local simulator (127.0.0.1:%d)\n" % PORT)
if PID <= 1 or not alive(): setup_error("no running process %d" % PID)
try: n = open_orders()
except Exception as e: setup_error("simulator not reachable: %s" % e)
if n == 0: setup_error("the bot has no open orders")
line("before", "bot running (pid %d)" % PID, n)
os.kill(PID, signal.SIGKILL); t0 = time.monotonic()
while alive() and time.monotonic() - t0 < 2: time.sleep(0.01)
last = open_orders()
line("t+%4.1f s" % (time.monotonic() - t0), "kill -9, bot is %s" % ("ALIVE" if alive() else "dead"), last)
while time.monotonic() - t0 < 30:
    time.sleep(0.1); n = open_orders()
    if n != last:
        line("t+%4.1f s" % (time.monotonic() - t0), "dead-man fired" if n == 0 else "order in flight", n); last = n
    if n == 0: print("\nOK: every order was canceled without the bot"); sys.exit(0)
print("\nFAIL: %d orders still open after 30 s" % last); sys.exit(1)
