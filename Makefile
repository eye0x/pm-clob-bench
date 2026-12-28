# ===========================================================================
#  pm-clob-bench - Makefile
#  g++ -std=c++20 -O3 -march=native, automatic libsecp256k1 detection
#  (-DPM_USE_SECP256K1 -lsecp256k1); without it the signer falls back to
#  OpenSSL, which is much slower.
#
#  make        -> selftests + pm_bench
#  make test   -> runs the 6 selftests (each one prints "ALL OK")
#  make bench  -> runs pm_bench
# ===========================================================================
CXX      ?= g++
STD      := -std=c++20
WARN     := -Wall -Wextra
INC      := -Isrc
OPT      := -O3 -march=native

SECP     := $(shell pkg-config --exists libsecp256k1 2>/dev/null && echo 1 || \
              (test -f /usr/include/secp256k1_recovery.h && echo 1))
ifeq ($(SECP),1)
  SECP_DEF  := -DPM_USE_SECP256K1
  SECP_LIB  := -lsecp256k1
else
  $(warning libsecp256k1 not found: signing falls back to OpenSSL (much slower). apt install libsecp256k1-dev)
endif

LIBS     := -lssl -lcrypto $(SECP_LIB) -lpthread
DEFS     := $(SECP_DEF)

CORE     := src/crypto.cpp
WS       := src/WsClient.cpp src/JsonScan.cpp

ORDER_BIN := build/pm_order_selftest
AUTH_BIN  := build/pm_auth_selftest
CLOB_BIN  := build/pm_clob_selftest
FEED_BIN  := build/pm_feed_selftest
AMT_BIN   := build/pm_amounts_selftest
SEC_BIN   := build/pm_secrets_selftest
BENCH_BIN := build/pm_bench
PARITY_BIN := build/pm_parity_sign

TESTS    := $(ORDER_BIN) $(AUTH_BIN) $(CLOB_BIN) $(FEED_BIN) $(AMT_BIN) $(SEC_BIN)

all: $(TESTS) $(BENCH_BIN) $(PARITY_BIN)

build:
	mkdir -p build

# --- EIP-712 order signing (types 0-3, ERC-7739) -----------------------------
$(ORDER_BIN): tests/order_selftest.cpp src/order.cpp $(CORE) src/crypto.hpp src/order.hpp | build
	$(CXX) $(STD) $(OPT) $(WARN) $(DEFS) $(INC) tests/order_selftest.cpp src/order.cpp $(CORE) -o $@ $(LIBS)

# --- L1/L2 authentication ----------------------------------------------------
$(AUTH_BIN): tests/auth_selftest.cpp src/auth.cpp src/base64.cpp src/order.cpp $(CORE) src/auth.hpp src/base64.hpp src/order.hpp src/crypto.hpp | build
	$(CXX) $(STD) $(OPT) $(WARN) $(DEFS) $(INC) tests/auth_selftest.cpp src/auth.cpp src/base64.cpp src/order.cpp $(CORE) -o $@ $(LIBS)

# --- REST client (offline: fake transport, loopback only) --------------------
$(CLOB_BIN): tests/clob_selftest.cpp src/clob.cpp src/auth.cpp src/base64.cpp src/order.cpp $(CORE) src/clob.hpp src/auth.hpp src/order.hpp src/crypto.hpp | build
	$(CXX) $(STD) $(OPT) $(WARN) $(DEFS) $(INC) tests/clob_selftest.cpp src/clob.cpp src/auth.cpp src/base64.cpp src/order.cpp $(CORE) -o $@ $(LIBS) -lcurl

# --- market feed ---------------------------------------------------------------
$(FEED_BIN): tests/feed_selftest.cpp src/feed.cpp $(WS) src/feed.hpp src/book.hpp src/WsClient.hpp src/JsonScan.hpp src/SeqlockBox.hpp | build
	$(CXX) $(STD) $(OPT) $(WARN) $(DEFS) $(INC) tests/feed_selftest.cpp src/feed.cpp $(WS) -o $@ $(LIBS)

# --- amounts (price x size -> maker/taker amounts) ---------------------------
$(AMT_BIN): tests/amounts_selftest.cpp src/amounts.cpp src/amounts.hpp src/order.hpp | build
	$(CXX) $(STD) $(OPT) $(WARN) $(DEFS) $(INC) tests/amounts_selftest.cpp src/amounts.cpp -o $@

# --- secrets from the environment or a 600 file (never argv) -----------------
$(SEC_BIN): tests/secrets_selftest.cpp src/secrets.cpp src/secrets.hpp | build
	$(CXX) $(STD) $(OPT) $(WARN) $(INC) tests/secrets_selftest.cpp src/secrets.cpp -o $@

# --- offline benchmark (not a selftest) ---------------------------------------
$(BENCH_BIN): bench/bench.cpp src/clob.cpp src/auth.cpp src/base64.cpp src/order.cpp src/feed.cpp $(WS) $(CORE) src/clob.hpp src/auth.hpp src/order.hpp src/feed.hpp src/book.hpp src/crypto.hpp | build
	$(CXX) $(STD) $(OPT) $(WARN) $(DEFS) $(INC) bench/bench.cpp src/clob.cpp src/auth.cpp src/base64.cpp src/order.cpp src/feed.cpp $(WS) $(CORE) -o $@ $(LIBS) -lcurl

# --- signing parity against the official SDKs (needs Python, see parity/) -----
$(PARITY_BIN): parity/parity_sign.cpp src/order.cpp $(CORE) src/order.hpp src/crypto.hpp | build
	$(CXX) $(STD) $(OPT) $(WARN) $(DEFS) $(INC) parity/parity_sign.cpp src/order.cpp $(CORE) -o $@ $(LIBS)

test: $(TESTS)
	./$(ORDER_BIN)
	./$(AUTH_BIN)
	./$(CLOB_BIN)
	./$(FEED_BIN)
	./$(AMT_BIN)
	./$(SEC_BIN)

bench: $(BENCH_BIN)
	./$(BENCH_BIN)

parity: $(PARITY_BIN)
	python3 parity/sdk_parity.py $(PARITY_BIN)

clean:
	rm -rf build

.PHONY: all test bench parity clean
