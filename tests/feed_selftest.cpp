// ===========================================================================
//  feed_selftest.cpp
//  OFFLINE tests of the "market" WebSocket feed. No network: fake frames
//  enter through MarketFeed::InjectText, the same parser as OnText.
//  Prints "ALL OK" or "FAIL: <reason>" for every failed check;
//  exit code 1 if anything failed.
//
//  The frames use the real names from the official asyncapi (event_type, asset_id,
//  market, bids, asks, price_changes, best_bid, best_ask, old_tick_size,
//  new_tick_size, timestamp, hash, epoch, seq). The "[WS] ..." stderr lines during
//  the test are the logs of resyncs triggered on purpose.
// ===========================================================================
#include "feed.hpp"

#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <string>
#include <thread>
#include <vector>

#include "JsonScan.hpp"

// Allocation counter: checks that parsing makes zero allocations.
namespace {
std::atomic<std::size_t> g_allocs{0};
}
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"
void* operator new(std::size_t n) {
    g_allocs.fetch_add(1, std::memory_order_relaxed);
    if (void* p = std::malloc(n ? n : 1)) return p;
    throw std::bad_alloc();
}
void* operator new[](std::size_t n) { return ::operator new(n); }
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }
#pragma GCC diagnostic pop

namespace {

int g_fail = 0;

void Check(bool cond, const char* what) {
    if (!cond) {
        std::printf("FAIL: %s\n", what);
        ++g_fail;
    }
}

void Section(const char* name, int fails_before) {
    std::printf("[%-14s] %s\n", name, g_fail == fails_before ? "ok" : "ERRORS");
}

constexpr char kAsset[] = "11111111111111111111111111111111111111111111111111111111111111111111111111111";
constexpr char kMirror[] = "22222222222222222222222222222222222222222222222222222222222222222222222222222";
constexpr char kMarket[] = "0xc0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0";

void Feed(pm::MarketFeed& f, const std::string& s) { f.InjectText(s.data(), s.size()); }

pm::PmBook Load(const pm::MarketFeed& f) {
    pm::PmBook b{};
    if (!f.Book(&b)) std::printf("FAIL: Book() returned nothing\n"), ++g_fail;
    return b;
}

// Snapshot like the official example: bids ASCENDING, asks DESCENDING (the order
// is not documented: the feed must sort anyway).
std::string Snapshot(const char* asset, const char* extra = "") {
    return std::string(R"({"event_type":"book","asset_id":")") + asset + R"(","market":")" + kMarket +
           R"(","bids":[{"price":".48","size":"30"},{"price":".49","size":"20"},{"price":".50","size":"15"}],)"
           R"("asks":[{"price":"0.54","size":"10"},{"price":"0.53","size":"60"},{"price":"0.52","size":"25"}],)"
           R"("timestamp":"1757908892351","hash":"0xabc123")" + extra + "}";
}

// price_change in the current schema, with the mirrored change of the other
// outcome in the same message (as really happens).
std::string Change(const char* price, const char* size, const char* side, const char* bb,
                   const char* ba, const char* extra = "") {
    return std::string(R"({"event_type":"price_change","market":")") + kMarket +
           R"(","price_changes":[{"asset_id":")" + kMirror +
           R"(","price":"0.5","size":"1","side":"SELL","hash":"ff","best_bid":"0.4","best_ask":"0.5"},)"
           R"({"asset_id":")" + kAsset + R"(","price":")" + price + R"(","size":")" + size +
           R"(","side":")" + side + R"(","hash":"56621a121a47ed9333273e21c83b660cff37ae50","best_bid":")" + bb +
           R"(","best_ask":")" + ba + "\"" + extra + R"(}],"timestamp":"1757908892999"})";
}

bool Ordered(const pm::PmBook& b) {
    for (std::uint32_t i = 1; i < b.bid_levels; ++i)
        if (!(b.bids[i - 1].price > b.bids[i].price)) return false;
    for (std::uint32_t i = 1; i < b.ask_levels; ++i)
        if (!(b.asks[i - 1].price < b.asks[i].price)) return false;
    return (b.bid_levels == 0 || (b.bid == b.bids[0].price && b.bid_size == b.bids[0].size)) &&
           (b.ask_levels == 0 || (b.ask == b.asks[0].price && b.ask_size == b.asks[0].size));
}

// ===========================================================================
void TestJscan() {
    const int f0 = g_fail;
    const std::string_view o = R"({"a":"x","n":12,"d":"0.25","arr":[1,{"k":"v"},"s"],"b":true})";
    std::string_view v, s;
    double d = 0;
    std::uint64_t u = 0;
    Check(jscan::FindMember(o, "a", &v) && jscan::AsString(v, &s) && s == "x", "FindMember/AsString");
    Check(jscan::FindMember(o, "n", &v) && jscan::AsUint64(v, &u) && u == 12, "AsUint64 number");
    Check(jscan::FindMember(o, "d", &v) && jscan::AsDouble(v, &d) && d == 0.25, "AsDouble string");
    Check(jscan::AsDouble("\".48\"", &d) && d == 0.48, "AsDouble \".48\"");
    Check(!jscan::FindMember(o, "zz", &v), "FindMember missing key");
    Check(jscan::FindMember(o, "arr", &v), "FindMember array");
    std::size_t pos = 0;
    std::string_view e;
    int n = 0;
    while (jscan::NextElement(v, &pos, &e)) ++n;
    Check(n == 3 && pos != std::string_view::npos, "NextElement: 3 elements");
    pos = 0;
    Check(!jscan::NextElement("[1,", &pos, &e) || !jscan::NextElement("[1,", &pos, &e),
          "NextElement on a truncated array");
    Section("jscan", f0);
}

void TestSnapshot() {
    const int f0 = g_fail;
    pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
    Check(f.version() == 0, "initial version 0");
    pm::PmBook b{};
    Check(!f.Book(&b), "Book() before any Store must fail");
    Feed(f, Snapshot(kAsset));
    Check(f.version() == 2, "one publication = version 2");
    b = Load(f);
    Check(b.valid, "snapshot: valid");
    Check(b.bid_levels == 3 && b.ask_levels == 3, "snapshot: 3 levels per side");
    Check(b.bids[0].price == 0.50 && b.bids[1].price == 0.49 && b.bids[2].price == 0.48,
          "snapshot: bid riordinati decrescenti");
    Check(b.asks[0].price == 0.52 && b.asks[1].price == 0.53 && b.asks[2].price == 0.54,
          "snapshot: asks sorted ascending");
    Check(b.bid == 0.50 && b.bid_size == 15 && b.ask == 0.52 && b.ask_size == 25, "snapshot: top");
    Check(b.exchange_ts_ms == 1757908892351ULL && b.local_ts_us > 0, "snapshot: timestamp");
    Check(b.hash_fnv != 0 && !b.seq_known && Ordered(b), "snapshot: hash/seq/order");
    Check(f.stats().book_updates.load() == 1, "snapshot: counter");

    // Different asset: dropped, no publication.
    const auto v = f.version();
    Feed(f, Snapshot(kMirror));
    Check(f.version() == v && f.stats().foreign_asset.load() == 1, "snapshot of another asset dropped");
    // PONG: not an event.
    Feed(f, "PONG");
    Check(f.version() == v && f.stats().pongs.load() == 1 && f.stats().parse_errors.load() == 0,
          "PONG ignored and counted");

    // Depth: 50 bids -> the best 40 kept, side truncated.
    std::string big = R"({"event_type":"book","asset_id":")" + std::string(kAsset) + R"(","bids":[)";
    for (int i = 1; i <= 50; ++i) {
        char lv[64];
        std::snprintf(lv, sizeof lv, "%s{\"price\":\"0.%02d\",\"size\":\"%d\"}", i > 1 ? "," : "", i, i);
        big += lv;
    }
    big += R"(],"asks":[{"price":"0.99","size":"1"}],"timestamp":"1","hash":""})";
    Feed(f, big);
    b = Load(f);
    Check(b.valid && b.bid_levels == pm::PmBook::kMaxLevels && b.bids_truncated && !b.asks_truncated,
          "50 levels: 40 kept, side truncated");
    Check(b.bid == 0.50 && b.bids[39].price == 0.11 && Ordered(b), "50 levels: the best ones");
    // The same 50 levels from best to worst: the last 10 arrive with the
    // side already full and worse than all (the other truncation branch).
    std::string desc = R"({"event_type":"book","asset_id":")" + std::string(kAsset) + R"(","bids":[)";
    for (int i = 50; i >= 1; --i) {
        char lv[64];
        std::snprintf(lv, sizeof lv, "%s{\"price\":\"0.%02d\",\"size\":\"%d\"}", i < 50 ? "," : "", i, i);
        desc += lv;
    }
    desc += R"(],"asks":[{"price":"0.99","size":"1"}],"timestamp":"1","hash":""})";
    Feed(f, desc);
    b = Load(f);
    Check(b.valid && b.bid_levels == pm::PmBook::kMaxLevels && b.bids_truncated &&
              b.bids[39].price == 0.11 && Ordered(b),
          "50 descending levels: truncation on the worst");
    Section("snapshot", f0);
}

void TestPriceChange() {
    const int f0 = g_fail;
    pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
    Feed(f, Snapshot(kAsset));
    pm::PmBook b;

    // New best bid 0.51 (best_ask stays 0.52).
    Feed(f, Change("0.51", "7", "BUY", "0.51", "0.52"));
    b = Load(f);
    Check(b.valid && b.bid == 0.51 && b.bid_size == 7 && b.bid_levels == 4 && Ordered(b), "bid insert at the top");
    Check(b.exchange_ts_ms == 1757908892999ULL, "price_change timestamp");
    Check(f.stats().foreign_asset.load() == 1, "mirrored change of the other asset dropped");
    // Size update of a middle level.
    Feed(f, Change("0.49", "99", "BUY", "0.51", "0.52"));
    b = Load(f);
    Check(b.bids[2].price == 0.49 && b.bids[2].size == 99 && b.bid_levels == 4, "middle bid update");
    // Removal of the best bid (size 0): back to 0.50.
    Feed(f, Change("0.51", "0", "BUY", "0.50", "0.52"));
    b = Load(f);
    Check(b.valid && b.bid == 0.50 && b.bid_levels == 3 && Ordered(b), "remove best bid");
    // Ask: insert in the middle, update, remove the best.
    Feed(f, Change("0.535", "5", "SELL", "0.50", "0.52"));
    b = Load(f);
    Check(b.ask_levels == 4 && b.asks[2].price == 0.535 && Ordered(b), "middle ask insert");
    Feed(f, Change("0.52", "1", "SELL", "0.50", "0.52"));
    b = Load(f);
    Check(b.ask_size == 1, "update best ask");
    Feed(f, Change("0.52", "0", "SELL", "0.50", "0.53"));
    b = Load(f);
    Check(b.valid && b.ask == 0.53 && b.ask_levels == 3 && Ordered(b), "remove best ask");
    // Removing a missing price: no effect.
    Feed(f, Change("0.11", "0", "BUY", "0.50", "0.53"));
    b = Load(f);
    Check(b.valid && b.bid_levels == 3, "remove of a missing level");
    // Empty side: best_bid "0" convention.
    Feed(f, Change("0.50", "0", "BUY", "0.49", "0.53"));
    Feed(f, Change("0.49", "0", "BUY", "0.48", "0.53"));
    Feed(f, Change("0.48", "0", "BUY", "0", "0.53"));
    b = Load(f);
    Check(b.valid && b.bid_levels == 0 && b.bid == 0, "empty bid side with best_bid \"0\"");
    Check(f.stats().resyncs.load() == 0 && f.stats().price_changes.load() == 10,
          "no resync and 10 changes applied");

    // Legacy schema (asset_id/hash at the root, "changes").
    pm::MarketFeed g(kAsset, "ws://127.0.0.1:1/");
    Feed(g, Snapshot(kAsset));
    Feed(g, std::string(R"({"event_type":"price_change","asset_id":")") + kAsset +
                R"(","changes":[{"price":"0.51","size":"3","side":"BUY"},{"price":"0.52","size":"0","side":"SELL"}],)"
                R"("timestamp":"5","hash":"aa"})");
    b = Load(g);
    Check(b.valid && b.bid == 0.51 && b.ask == 0.53 && Ordered(b), "schema legacy changes");
    Section("price_change", f0);
}

void TestTickAndBatch() {
    const int f0 = g_fail;
    pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
    const std::string tick = std::string(R"({"event_type":"tick_size_change","asset_id":")") + kAsset +
                             R"(","market":")" + kMarket +
                             R"(","old_tick_size":"0.01","new_tick_size":"0.001","timestamp":"100000000"})";
    Feed(f, tick);
    pm::PmBook b = Load(f);
    Check(b.tick_size == 0.001 && !b.valid && f.stats().tick_changes.load() == 1, "tick_size_change");

    // Batch: snapshot + change + tick + last_trade_price, applied in order.
    // The last event (the trade) carries the most recent timestamp.
    pm::MarketFeed g(kAsset, "ws://127.0.0.1:1/");
    const std::string batch = "  [" + Snapshot(kAsset) + "," + Change("0.51", "7", "BUY", "0.51", "0.52") +
                              "," + tick + R"(,{"event_type":"last_trade_price","asset_id":")" + kAsset +
                              R"(","price":"0.5","size":"3","side":"BUY","timestamp":"100000001","fee_rate_bps":"0"}])";
    Feed(g, batch);
    b = Load(g);
    Check(b.valid && b.bid == 0.51 && b.tick_size == 0.001 && b.exchange_ts_ms == 100000001ULL &&
              b.last_trade_price == 0.5 && b.last_trade_size == 3,
          "batch: all events, in order");
    Check(g.stats().book_updates.load() == 1 && g.stats().price_changes.load() == 1 &&
              g.stats().tick_changes.load() == 1 && g.stats().last_trades.load() == 1 &&
              g.stats().other_events.load() == 0,
          "batch: counters");
    Check(g.version() == 8, "batch: one publication per applied event (4)");
    // The change before the snapshot in the same batch must be dropped.
    pm::MarketFeed h(kAsset, "ws://127.0.0.1:1/");
    Feed(h, "[" + Change("0.51", "7", "BUY", "0.51", "0.52") + "," + Snapshot(kAsset) + "]");
    b = Load(h);
    Check(b.valid && b.bid == 0.50 && h.stats().discarded.load() == 1, "change before the snapshot dropped");
    Section("tick + batch", f0);
}

void TestResync() {
    const int f0 = g_fail;
    pm::PmBook b;
    // 1) Empty hash (deprecated after NEX): NOT a reason to resync.
    {
        pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
        Feed(f, Snapshot(kAsset));
        std::string c = Change("0.51", "7", "BUY", "0.51", "0.52");
        c.replace(c.find("56621a121a47ed9333273e21c83b660cff37ae50"), 40, "");
        Feed(f, c);
        b = Load(f);
        Check(b.valid && !f.resync_pending() && b.hash_fnv == 0, "empty hash accepted without resync");
    }
    // 2) Top different from best_bid/best_ask -> invalid, then snapshot -> valid.
    {
        pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
        Feed(f, Snapshot(kAsset));
        Feed(f, Change("0.51", "7", "BUY", "0.505", "0.52"));
        b = Load(f);
        Check(!b.valid && f.resync_pending() && f.stats().top_mismatches.load() == 1 &&
                  f.stats().resyncs.load() == 1,
              "top mismatch: book invalid and resync requested");
        Feed(f, Change("0.40", "1", "BUY", "0.51", "0.52"));
        Check(f.stats().discarded.load() == 1, "change on an invalid book dropped");
        Feed(f, Snapshot(kAsset));
        b = Load(f);
        Check(b.valid && !f.resync_pending(), "new snapshot: valid again");
        // With the check off the same change goes through.
        f.set_verify_top(false);
        Feed(f, Change("0.51", "7", "BUY", "0.505", "0.52"));
        Check(Load(f).valid, "verify_top off");
    }
    // 3) seq/epoch: contiguous ok, duplicate skipped, gap -> resync.
    {
        pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
        Feed(f, Snapshot(kAsset, R"(,"epoch":"019b1a6e-4c2f","seq":41)"));
        b = Load(f);
        Check(b.valid && b.seq_known && b.seq == 41 && b.epoch_fnv != 0, "snapshot with epoch/seq");
        Feed(f, Change("0.51", "7", "BUY", "0.51", "0.52", R"(,"epoch":"019b1a6e-4c2f","seq":42)"));
        b = Load(f);
        Check(b.valid && b.seq == 42 && b.bid == 0.51, "contiguous seq applied");
        const auto v = f.version();
        Feed(f, Change("0.51", "999", "BUY", "0.51", "0.52", R"(,"epoch":"019b1a6e-4c2f","seq":42)"));
        b = Load(f);
        Check(f.stats().duplicates.load() == 1 && b.bid_size == 7 && f.version() == v,
              "duplicate seq skipped without publishing");
        Feed(f, Change("0.51", "8", "BUY", "0.51", "0.52", R"(,"epoch":"019b1a6e-4c2f","seq":44)"));
        b = Load(f);
        Check(!b.valid && f.stats().gaps.load() == 1 && f.resync_pending(), "seq gap: resync");
        Feed(f, Snapshot(kAsset, R"(,"epoch":"019b1a6e-4c2f","seq":50)"));
        Feed(f, Change("0.51", "8", "BUY", "0.51", "0.52", R"(,"epoch":"0200-new","seq":51)"));
        Check(!Load(f).valid && f.stats().gaps.load() == 2, "epoch changed: resync");
    }
    // 4) Snapshot without seq + numbered changes: accepted (rollout phase).
    {
        pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
        Feed(f, Snapshot(kAsset));
        Feed(f, Change("0.51", "7", "BUY", "0.51", "0.52", R"(,"epoch":"e1","seq":7)"));
        Feed(f, Change("0.51", "8", "BUY", "0.51", "0.52", R"(,"epoch":"e1","seq":8)"));
        b = Load(f);
        Check(b.valid && b.seq == 8 && b.bid_size == 8, "snapshot without seq, numbered changes");
    }
    // 4b) NEX: full format after 12/29 (hash "" everywhere, epoch/seq).
    {
        pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
        std::string s = Snapshot(kAsset, R"(,"epoch":"9f1c-uuid","seq":100)");
        s.replace(s.find("0xabc123"), 8, "");
        Feed(f, s);
        std::string c = Change("0.51", "7", "BUY", "0.51", "0.52", R"(,"epoch":"9f1c-uuid","seq":101)");
        c.replace(c.find("56621a121a47ed9333273e21c83b660cff37ae50"), 40, "");
        c.replace(c.find("\"hash\":\"ff\""), 11, "\"hash\":\"\"");
        Feed(f, c);
        b = Load(f);
        Check(b.valid && b.seq == 101 && b.hash_fnv == 0 && f.stats().resyncs.load() == 0,
              "NEX: empty hash on snapshot and change, sequence followed");
    }
    // 4c) NEX: change without seq once the sequence is locked -> rebuild.
    {
        pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
        Feed(f, Snapshot(kAsset, R"(,"epoch":"e1","seq":10)"));
        Feed(f, Change("0.51", "7", "BUY", "0.51", "0.52"));
        b = Load(f);
        Check(!b.valid && f.resync_pending() && f.stats().gaps.load() == 1,
              "NEX: change without seq after a known seq -> resync");
        // Legacy schema with the sequence locked: same rule.
        pm::MarketFeed g(kAsset, "ws://127.0.0.1:1/");
        Feed(g, Snapshot(kAsset, R"(,"epoch":"e1","seq":10)"));
        Feed(g, std::string(R"({"event_type":"price_change","asset_id":")") + kAsset +
                    R"(","changes":[{"price":"0.51","size":"3","side":"BUY"}],"timestamp":"5","hash":""})");
        Check(!Load(g).valid && g.resync_pending(), "NEX: legacy change without seq after a known seq -> resync");
    }
    // 4d) NEX: snapshot older than the position -> dropped; after a
    //     resync the snapshot (even with a lower seq, new epoch) goes through.
    {
        pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
        Feed(f, Snapshot(kAsset, R"(,"epoch":"e1","seq":10)"));
        Feed(f, Change("0.51", "7", "BUY", "0.51", "0.52", R"(,"epoch":"e1","seq":11)"));
        const auto v = f.version();
        Feed(f, Snapshot(kAsset, R"(,"epoch":"e1","seq":9)"));
        b = Load(f);
        Check(b.valid && b.seq == 11 && b.bid == 0.51 && f.version() == v && f.stats().duplicates.load() == 1,
              "NEX: old snapshot (seq 9 < 11) dropped");
        Feed(f, Snapshot(kAsset, R"(,"epoch":"e1","seq":11)"));
        b = Load(f);
        Check(b.valid && b.seq == 11 && b.bid == 0.50, "NEX: snapshot at the same position applied");
        // Gap -> resync -> snapshot of the new epoch with seq 3 -> valid; then 4.
        Feed(f, Change("0.51", "7", "BUY", "0.51", "0.52", R"(,"epoch":"e1","seq":13)"));
        Check(!Load(f).valid && f.resync_pending(), "NEX: gap 11 -> 13 -> resync");
        Feed(f, Snapshot(kAsset, R"(,"epoch":"e2","seq":3)"));
        Feed(f, Change("0.51", "7", "BUY", "0.51", "0.52", R"(,"epoch":"e2","seq":4)"));
        b = Load(f);
        Check(b.valid && b.seq == 4 && b.bid == 0.51 && !f.resync_pending(),
              "NEX: new epoch after the resync, sequence resumed");
        // Late change from the old epoch -> restart, rebuild.
        Feed(f, Change("0.51", "9", "BUY", "0.51", "0.52", R"(,"epoch":"e1","seq":14)"));
        Check(!Load(f).valid, "NEX: change from another epoch -> resync");
    }
    // 4e) NEX: first snapshot without seq, change without seq (rollout), then the
    //     first numbered one locks the sequence and the next gap is seen.
    {
        pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
        Feed(f, Snapshot(kAsset));
        Feed(f, Change("0.51", "6", "BUY", "0.51", "0.52"));
        Check(Load(f).valid && !Load(f).seq_known, "NEX: snapshot and change without seq arriving");
        Feed(f, Change("0.51", "7", "BUY", "0.51", "0.52", R"(,"epoch":"e1","seq":20)"));
        Check(Load(f).valid && Load(f).seq == 20, "NEX: first numbered change locks");
        Feed(f, Change("0.51", "8", "BUY", "0.51", "0.52", R"(,"epoch":"e1","seq":22)"));
        Check(!Load(f).valid && f.stats().gaps.load() == 1, "NEX: gap after locking -> resync");
    }
    // 5) Unreadable data / crossed book / truncated side emptied.
    {
        pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
        Feed(f, Snapshot(kAsset));
        Feed(f, Change("abc", "7", "BUY", "0.51", "0.52"));
        Check(!Load(f).valid && f.stats().parse_errors.load() == 1, "unreadable price: invalid");
        Feed(f, Snapshot(kAsset));
        Feed(f, Change("0.60", "7", "BUY", "0.60", "0.52"));
        Check(!Load(f).valid, "crossed book: invalid");
        Feed(f, std::string(R"({"event_type":"book","asset_id":")") + kAsset +
                    R"(","bids":[{"price":"0.6","size":"1"}],"asks":[{"price":"0.5","size":"1"}],"timestamp":"1","hash":""})");
        Check(!Load(f).valid, "crossed snapshot rejected");
    }
    // 6) Only one resync in flight: bursts of errors do not multiply the requests.
    {
        pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
        Feed(f, Snapshot(kAsset));
        Feed(f, Change("0.51", "7", "BUY", "0.1", "0.52"));
        Feed(f, Snapshot(kAsset));
        Check(f.stats().resyncs.load() == 1, "resync counted once");
    }
    Section("resync", f0);
}

void TestMalformed() {
    const int f0 = g_fail;
    pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
    Feed(f, Snapshot(kAsset));
    const auto v = f.version();
    const char* bad[] = {"", "   ", "{", "[{\"event_type\":\"book\"", "{\"x\":1}", "garbage",
                         "{\"event_type\":\"price_change\",\"market\":\"m\"}", "[1,2,", "{\"event_type\":7}"};
    // Every frame must increase parse_errors (a broken array can count
    // more than one error: one per unreadable element, one for the array).
    for (const char* s : bad) {
        const auto before = f.stats().parse_errors.load();
        f.InjectText(s, std::char_traits<char>::length(s));
        if (f.stats().parse_errors.load() <= before) {
            std::printf("FAIL: malformed frame not counted: '%s'\n", s);
            ++g_fail;
        }
    }
    Check(f.version() == v && Load(f).valid, "malformed frames: book intact");
    Section("malformed", f0);
}

void TestAllocations() {
    const int f0 = g_fail;
    pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
    // Frames prepared beforehand: their allocations do not count.
    // Monotonic sequence over all rounds (NEX: a snapshot older than the
    // position is dropped and a change without seq with the sequence locked
    // triggers a rebuild, so every frame carries its own seq).
    const auto ex = [](int seq) {
        char extra[48];
        std::snprintf(extra, sizeof extra, ",\"epoch\":\"e\",\"seq\":%d", seq);
        return std::string(extra);
    };
    std::vector<std::string> frames;
    int seq = 1;
    for (int r = 0; r < 20; ++r) {
        frames.push_back(Snapshot(kAsset, ex(seq).c_str()));
        for (int i = 0; i < 64; ++i)
            frames.push_back(Change("0.49", i % 2 ? "5" : "6", "BUY", "0.50", "0.52", ex(++seq).c_str()));
        const std::string bs = Snapshot(kAsset, ex(++seq).c_str());
        frames.push_back("[" + bs + "," + Change("0.49", "1", "BUY", "0.50", "0.52", ex(seq + 1).c_str()) + "]");
        ++seq;
        frames.push_back("PONG");
    }
    Feed(f, Snapshot(kAsset, ex(0).c_str()));
    const std::size_t before = g_allocs.load();
    for (const auto& fr : frames) f.InjectText(fr.data(), fr.size());
    const std::size_t allocs = g_allocs.load() - before;
    Check(allocs == 0, "parsing allocates on the heap");
    Check(Load(f).valid && f.stats().resyncs.load() == 0, "allocations: valid final state");
    std::printf("    parse: %zu allocations over %d frames\n", allocs, 20 * 67);
    Section("allocations", f0);
}

std::string LastTrade(const char* asset, const char* price, const char* size, const char* ts) {
    std::string s = R"({"event_type":"last_trade_price",)";
    if (asset != nullptr) s += std::string(R"("asset_id":")") + asset + "\",";
    s += std::string(R"("market":")") + kMarket + R"(","price":")" + price + R"(","size":")" + size +
         R"(","side":"SELL","fee_rate_bps":"0")";
    if (ts != nullptr) s += std::string(R"(,"timestamp":")") + ts + "\"";
    return s + "}";
}

void TestLastTrade() {
    const int f0 = g_fail;
    pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
    Feed(f, Snapshot(kAsset));
    auto v = f.version();
    // With our asset_id.
    Feed(f, LastTrade(kAsset, "0.52", "12.5", "1757908893000"));
    pm::PmBook b = Load(f);
    Check(b.last_trade_price == 0.52 && b.last_trade_size == 12.5 && b.exchange_ts_ms == 1757908893000ULL &&
              f.version() == v + 2 && f.stats().last_trades.load() == 1,
          "last_trade with asset_id");
    Check(b.valid && b.bid == 0.50 && b.ask == 0.52 && Ordered(b), "last_trade: book intact");
    // Without asset_id: market event, accepted. Without timestamp: ts unchanged.
    v = f.version();
    Feed(f, LastTrade(nullptr, ".51", "0", nullptr));
    b = Load(f);
    Check(b.last_trade_price == 0.51 && b.last_trade_size == 0 && b.exchange_ts_ms == 1757908893000ULL &&
              f.version() == v + 2 && f.stats().last_trades.load() == 2,
          "last_trade without asset_id (and without timestamp)");
    // Other asset: dropped, no publication.
    v = f.version();
    const auto foreign = f.stats().foreign_asset.load();
    Feed(f, LastTrade(kMirror, "0.48", "3", "1757908894000"));
    b = Load(f);
    Check(f.version() == v && b.last_trade_price == 0.51 && f.stats().foreign_asset.load() == foreign + 1 &&
              f.stats().last_trades.load() == 2,
          "last_trade of another asset: dropped");
    // Malformed: price 0/negative/NaN, negative size, missing fields, non-string asset.
    const std::string bad[] = {LastTrade(kAsset, "0", "1", "1"), LastTrade(kAsset, "-0.5", "1", "1"),
                               LastTrade(kAsset, "nan", "1", "1"), LastTrade(kAsset, "0.5", "-1", "1"),
                               LastTrade(kAsset, "abc", "1", "1"),
                               R"({"event_type":"last_trade_price","size":"1"})",
                               R"({"event_type":"last_trade_price","price":"0.5"})",
                               R"({"event_type":"last_trade_price","asset_id":7,"price":"0.5","size":"1"})"};
    for (const std::string& x : bad) {
        const auto pe = f.stats().parse_errors.load();
        v = f.version();
        Feed(f, x);
        if (f.version() != v || f.stats().parse_errors.load() != pe + 1) {
            std::printf("FAIL: malformed last_trade accepted or not counted: %s\n", x.c_str());
            ++g_fail;
        }
    }
    Check(Load(f).last_trade_price == 0.51 && f.stats().last_trades.load() == 2, "malformed: last trade unchanged");
    // Never counted among the "other" events; best_bid_ask is.
    Check(f.stats().other_events.load() == 0, "last_trade counted in other_events");
    Feed(f, std::string(R"({"event_type":"best_bid_ask","asset_id":")") + kAsset + R"(","best_bid":"0.5"})");
    Check(f.stats().other_events.load() == 1, "best_bid_ask not counted in other_events");
    // With an invalid book the trade is published anyway (it does not touch valid).
    pm::MarketFeed g(kAsset, "ws://127.0.0.1:1/");
    Feed(g, LastTrade(kAsset, "0.7", "1", "5"));
    b = Load(g);
    Check(!b.valid && b.last_trade_price == 0.7 && b.exchange_ts_ms == 5, "last_trade on an invalid book");
    // The book header stays within two cache lines.
    Check(offsetof(pm::PmBook, bids) < 128 && offsetof(pm::PmBook, bids) == 112, "layout: bids a offset 112");
    Section("last_trade", f0);
}

struct WakeCounter {
    std::atomic<std::uint64_t> n{0};
};
void OnWake(void* arg) noexcept { static_cast<WakeCounter*>(arg)->n.fetch_add(1, std::memory_order_relaxed); }

void TestWake() {
    const int f0 = g_fail;
    WakeCounter w;
    pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
    f.SetWake(&OnWake, &w);
    // version() starts at 0 and grows by 2 for every Store: wakeups = version/2.
    Feed(f, Snapshot(kAsset, R"(,"epoch":"e","seq":1)"));
    Check(w.n.load() == 1 && f.version() == 2, "wake: snapshot -> one wakeup");
    for (int i = 0; i < 10; ++i) {
        char extra[48];
        std::snprintf(extra, sizeof extra, ",\"epoch\":\"e\",\"seq\":%d", i + 2);
        Feed(f, Change("0.49", i % 2 ? "5" : "6", "BUY", "0.50", "0.52", extra));
    }
    Check(w.n.load() == 11 && f.version() == 22, "wake: one wakeup per publication (snapshot + 10 changes)");
    // No publication -> no wakeup: other asset, malformed frames,
    // duplicate seq, PONG, ignored event.
    const auto v = f.version();
    const auto n = w.n.load();
    Feed(f, Snapshot(kMirror));
    Feed(f, LastTrade(kMirror, "0.5", "1", "1"));
    Feed(f, std::string(R"({"event_type":"tick_size_change","asset_id":")") + kMirror +
                R"(","new_tick_size":"0.001"})");
    Feed(f, "garbage");
    Feed(f, "{\"event_type\":\"price_change\",\"market\":\"m\"}");
    Feed(f, LastTrade(kAsset, "abc", "1", "1"));
    Feed(f, Change("0.49", "6", "BUY", "0.50", "0.52", ",\"epoch\":\"e\",\"seq\":5"));   // duplicate
    Feed(f, "PONG");
    Feed(f, std::string(R"({"event_type":"new_market","market":")") + kMarket + "\"}");
    Check(f.version() == v && w.n.load() == n, "wake: fired without a publication (other asset / malformed)");
    // Every publication, including the one that INVALIDATES the book, wakes the
    // consumer: it must know at once that it should stop quoting.
    Feed(f, Change("0.49", "6", "BUY", "0.50", "0.52", ",\"epoch\":\"e\",\"seq\":40"));   // gap
    Check(!Load(f).valid && w.n.load() == n + 1 && f.version() == v + 2, "wake: invalidation -> one wakeup");
    Feed(f, LastTrade(kAsset, "0.5", "1", "1"));
    Check(w.n.load() == n + 2 && w.n.load() * 2 == f.version(), "wake: invariant wakeups == version/2");
    // Without a callback: no side effects.
    pm::MarketFeed g(kAsset, "ws://127.0.0.1:1/");
    Feed(g, Snapshot(kAsset));
    Check(g.version() == 2 && w.n.load() == n + 2, "wake: callback of another feed called");
    // Zero allocations with the callback set too.
    const std::string c = Change("0.49", "7", "BUY", "0.50", "0.52");
    const std::string lt = LastTrade(kAsset, "0.5", "1", "1");
    Feed(g, Snapshot(kAsset));
    g.SetWake(&OnWake, &w);
    const std::size_t before = g_allocs.load();
    for (int i = 0; i < 200; ++i) {
        g.InjectText(c.data(), c.size());
        g.InjectText(lt.data(), lt.size());
    }
    Check(g_allocs.load() == before, "wake/last_trade: the hot path allocates");
    Section("wake", f0);
}

// Concurrent reader: never a "torn" book (top consistent with the levels,
// levels sorted), Load never blocked; version grows only with Store.
void TestConcurrentReader() {
    const int f0 = g_fail;
    pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
    f.set_verify_top(false);
    Feed(f, Snapshot(kAsset));
    std::atomic<bool> stop{false};
    std::atomic<std::uint64_t> loads{0}, torn{0}, misses{0};
    std::thread reader([&] {
        pm::PmBook b;
        std::uint64_t last_v = 0;
        while (!stop.load(std::memory_order_acquire)) {
            const std::uint64_t v = f.version();
            if (v < last_v || (v & 1)) {
                // odd = write in progress: allowed, but version must not go down
                if (v < last_v) torn.fetch_add(1);
            }
            last_v = v;
            if (f.Book(&b)) {
                loads.fetch_add(1, std::memory_order_relaxed);
                if (!Ordered(b) || b.bid_levels > pm::PmBook::kMaxLevels) torn.fetch_add(1);
            } else {
                misses.fetch_add(1, std::memory_order_relaxed);
            }
        }
    });
    std::string c[2] = {Change("0.51", "7", "BUY", "0", "1"), Change("0.51", "0", "BUY", "0", "1")};
    for (int i = 0; i < 100000; ++i) f.InjectText(c[i & 1].data(), c[i & 1].size());
    stop.store(true, std::memory_order_release);
    reader.join();
    Check(torn.load() == 0, "concurrent reader: torn book or version going back");
    Check(loads.load() > 0, "concurrent reader: no successful Load");
    Check(f.version() == 2 + 2 * 100000ULL, "version = 2 x publications");
    std::printf("    reader: %llu successful loads, %llu retried (writer too fast)\n",
                static_cast<unsigned long long>(loads.load()), static_cast<unsigned long long>(misses.load()));
    Section("concurrency", f0);
}

// WsClient callbacks with a client that was never started (no socket): OnOpen
// invalidates, OnClose invalidates, OnTick does not block and does not touch the network.
void TestCallbacks() {
    const int f0 = g_fail;
    pm::MarketFeed f(kAsset, "ws://127.0.0.1:1/");
    polymarket::ws::WsConfig cfg;
    cfg.url = "ws://127.0.0.1:1/";
    polymarket::ws::WsClient dummy(cfg, &f);
    Feed(f, Snapshot(kAsset));
    f.OnClose(dummy, "test");
    Check(!Load(f).valid, "OnClose: invalid book published");
    Feed(f, Snapshot(kAsset));
    f.OnOpen(dummy);   // SendText fails (no socket): reconnection request
    Check(!Load(f).valid && Load(f).bid_levels == 0, "OnOpen: starts again from zero");
    f.OnTick(dummy, 0);
    Check(true, "OnTick without a socket");
    // NEX: maintenance window. The WS drops (1012), reconnects, the
    // publisher restarts with a new epoch: no old state reused.
    {
        pm::MarketFeed g(kAsset, "ws://127.0.0.1:1/");
        polymarket::ws::WsClient dm(cfg, &g);
        Feed(g, Snapshot(kAsset, R"(,"epoch":"e1","seq":50)"));
        Feed(g, Change("0.51", "7", "BUY", "0.51", "0.52", R"(,"epoch":"e1","seq":51)"));
        Check(Load(g).valid && Load(g).seq == 51, "NEX maintenance: book valid before");
        g.OnClose(dm, "1012 maintenance");
        Check(!Load(g).valid && !Load(g).seq_known, "NEX maintenance: close -> invalid book published");
        Feed(g, Change("0.51", "8", "BUY", "0.51", "0.52", R"(,"epoch":"e1","seq":52)"));
        Check(!Load(g).valid && g.stats().discarded.load() == 1, "NEX maintenance: queued change dropped");
        g.OnOpen(dm);
        Check(!Load(g).valid && Load(g).bid_levels == 0, "NEX maintenance: reopening from zero");
        Feed(g, Snapshot(kAsset, R"(,"epoch":"e2","seq":3)"));
        Feed(g, Change("0.51", "9", "BUY", "0.51", "0.52", R"(,"epoch":"e2","seq":4)"));
        pm::PmBook b = Load(g);
        Check(b.valid && b.seq == 4 && b.bid == 0.51 && b.bid_size == 9, "NEX maintenance: new epoch, book rebuilt");
        Feed(g, Change("0.51", "1", "BUY", "0.51", "0.52", R"(,"epoch":"e1","seq":53)"));
        Check(!Load(g).valid && g.resync_pending(), "NEX maintenance: change from the old publisher -> resync");
    }
    pm::MarketFeed bad("abc", "ws://x/");
    Check(!bad.Start(), "Start with a non-decimal asset_id");
    pm::MarketFeed bad2(kAsset, "http://x/");
    Check(!bad2.Start(), "Start with a non-ws(s) URL");
    Section("callback", f0);
}

}  // namespace

int main() {
    std::printf("pm_feed_selftest - feed WebSocket market Polymarket\n");
    TestJscan();
    TestSnapshot();
    TestPriceChange();
    TestTickAndBatch();
    TestLastTrade();
    TestWake();
    TestResync();
    TestMalformed();
    TestAllocations();
    TestConcurrentReader();
    TestCallbacks();
    if (g_fail != 0) {
        std::printf("FAIL: %d checks failed\n", g_fail);
        return 1;
    }
    std::printf("ALL OK\n");
    return 0;
}
