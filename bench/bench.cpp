// ===========================================================================
//  bench.cpp
//  OFFLINE benchmark of the tick-to-trade chain of the Polymarket connector:
//
//    [parse]  feed.InjectText(frame)         price_change -> PmBook -> Store()
//    [read]   feed.Book(&book)               Load from the SeqlockBox
//    [decide] TOY stub (see Decide below)    -> reused Order
//    [sign]   SignOrder (EIP-712) + SignatureHex
//    [json]   AppendOrderEnvelope            POST /order body
//    [hmac]   BuildL2Headers                 L2 headers (HMAC-SHA256)
//    [total]  from before parse to after hmac
//
//  No network: the feed is never started (InjectText only) and the gateway
//  stays in dry-run. One steady_clock timestamp between stages: each stage is
//  the difference between two consecutive reads, total is the difference
//  between the first and the last (no extra read).
//
//  Frames: one "book" snapshot, then price_change in the current schema
//  (price_changes with asset_id/hash/best_bid/best_ask/epoch/seq, plus the
//  mirrored change of the other outcome as in the real feed). seq ALWAYS
//  grows: repeating the same frames would get them dropped as duplicates and
//  [parse] would measure a no-op. The frame is composed outside the measured
//  zone (in production that is the network's job). The change cycle brings
//  the book back to its initial state and best_bid/best_ask are the real
//  ones: the top check stays ON and its cost is inside [parse].
//
//  Allocations: a counter on operator new attributes them to the stage where
//  they happen. With the current modules [sign] and [hmac] allocate (r/s from
//  crypto::SignDigestRaw; decoded secret, message and base64 inside
//  BuildL2Headers): the bench measures and prints this instead of hiding it.
//
//  Key: Hardhat #0, public, test only. Ids and credentials are synthetic.
// ===========================================================================
#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <new>
#include <string>
#include <vector>

#include "auth.hpp"
#include "clob.hpp"
#include "crypto.hpp"
#include "feed.hpp"
#include "order.hpp"

// ---------------------------------------------------------------------------
//  Allocation counter (this executable only)
// ---------------------------------------------------------------------------
namespace {
std::atomic<std::uint64_t> g_allocs{0};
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

using Clock = std::chrono::steady_clock;

inline std::uint64_t NowNs() noexcept {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count());
}
inline std::uint64_t Allocs() noexcept { return g_allocs.load(std::memory_order_relaxed); }

// --- test data -------------------------------------------------------------
constexpr char kKeyHex[] = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
constexpr char kAddr[] = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
constexpr char kAsset[] = "11111111111111111111111111111111111111111111111111111111111111111111111111111";
constexpr char kMirror[] = "22222222222222222222222222222222222222222222222222222222222222222222222222222";
constexpr char kMarket[] = "0xc0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0";
constexpr char kEpoch[] = "00000000-0000-4000-8000-000000000001";
constexpr char kApiKey[] = "11111111-2222-3333-4444-555555555555";
constexpr char kSecret[] = "yMnKy8zNzs_Q0dLT1NXW19jZ2tvc3d7f4OHi4-Tl5uc=";
constexpr char kPassphrase[] = "pass-phrase-xyz";

constexpr std::uint64_t kSeq0 = 1000;              // seq of the snapshot
constexpr std::uint64_t kSaltBase = 4'000'000'000ULL;
constexpr std::uint64_t kMaxSafeInteger = 9007199254740991ULL;  // 2^53 - 1

// Change cycle on the snapshot book (bids .50/.49/.48, asks .52/.53/.54):
// best_bid/best_ask are the values after the change, and after the last one
// the book is back to its initial state.
struct ChangeSpec {
    const char* price;
    const char* size;
    const char* side;
    const char* best_bid;
    const char* best_ask;
};
constexpr ChangeSpec kCycle[] = {
    {"0.51", "7", "BUY", "0.51", "0.52"},     // new best bid
    {"0.52", "30", "SELL", "0.51", "0.52"},   // update best ask
    {"0.515", "5", "SELL", "0.51", "0.515"},  // better ask inside the spread
    {"0.49", "44", "BUY", "0.51", "0.515"},   // deep bid update
    {"0.515", "0", "SELL", "0.51", "0.52"},   // the new ask goes
    {"0.51", "0", "BUY", "0.50", "0.52"},     // the new bid goes
    {"0.52", "25", "SELL", "0.50", "0.52"},   // ask back as it was
    {"0.49", "20", "BUY", "0.50", "0.52"},    // bid back as it was
};
constexpr std::size_t kCycleLen = sizeof(kCycle) / sizeof(kCycle[0]);

// price_change frame in the caller's buffer (snprintf: no allocation).
std::size_t ComposeChange(char* buf, std::size_t cap, const ChangeSpec& c, std::uint64_t seq,
                          std::uint64_t ts_ms) {
    const int n = std::snprintf(
        buf, cap,
        R"({"event_type":"price_change","market":"%s","price_changes":[)"
        R"({"asset_id":"%s","price":"%s","size":"%s","side":"%s","hash":"",)"
        R"("best_bid":"%s","best_ask":"%s","epoch":"%s","seq":%llu},)"
        R"({"asset_id":"%s","price":"%s","size":"%s","side":"%s","hash":"9c8375f3c8736780c42b07dcf3ac0fce3a2985fb",)"
        R"("best_bid":"%s","best_ask":"%s","epoch":"%s","seq":%llu}],"timestamp":"%llu"})",
        kMarket,
        // mirrored (other outcome): same seq, opposite side, price 1-p
        kMirror, c.price, c.size, std::strcmp(c.side, "BUY") == 0 ? "SELL" : "BUY", "0.48", "0.49",
        kEpoch, static_cast<unsigned long long>(seq),
        kAsset, c.price, c.size, c.side, c.best_bid, c.best_ask, kEpoch,
        static_cast<unsigned long long>(seq), static_cast<unsigned long long>(ts_ms));
    return (n > 0 && static_cast<std::size_t>(n) < cap) ? static_cast<std::size_t>(n) : 0;
}

std::string Snapshot() {
    return std::string(R"({"event_type":"book","asset_id":")") + kAsset + R"(","market":")" + kMarket +
           R"(","bids":[{"price":"0.48","size":"30"},{"price":"0.49","size":"20"},{"price":"0.50","size":"15"}],)"
           R"("asks":[{"price":"0.54","size":"10"},{"price":"0.53","size":"60"},{"price":"0.52","size":"25"}],)"
           R"("timestamp":"1757908892351","hash":"0xabc123","epoch":")" + kEpoch +
           R"(","seq":)" + std::to_string(kSeq0) + "}";
}

// Integer -> reused string (to_chars on the stack + assign: no allocation
// while the capacity is enough).
inline void AssignU64(std::string* s, std::uint64_t v) noexcept {
    char buf[24];
    const auto r = std::to_chars(buf, buf + sizeof(buf), v);
    s->assign(buf, static_cast<std::size_t>(r.ptr - buf));
}

// ---------------------------------------------------------------------------
//  Toy decision stage
// ---------------------------------------------------------------------------
// The decision logic of the private engine is NOT in this repository. This
// stub only stands in for it: it checks that the book is valid and always
// bids a fixed 20 shares at a fixed 0.50 (maker 10 USDC, taker 20 shares, in
// 1e-6 units). Only salt and timestamp change from one order to the next,
// so the stages after it (sign, json, hmac) still work on a fresh order.
constexpr std::uint64_t kToyMakerMicro = 10'000'000;   // 20 x 0.50 USDC
constexpr std::uint64_t kToyTakerMicro = 20'000'000;   // 20 shares
bool Decide(const pm::PmBook& b, std::uint64_t salt, std::uint64_t ts_ms, pm::Order* o) noexcept {
    if (!b.valid) return false;
    o->side = pm::Side::Buy;
    AssignU64(&o->salt, salt);
    AssignU64(&o->timestamp, ts_ms);
    AssignU64(&o->maker_amount, kToyMakerMicro);
    AssignU64(&o->taker_amount, kToyTakerMicro);
    return true;
}

// ---------------------------------------------------------------------------
//  Statistics
// ---------------------------------------------------------------------------
enum Stage { kParse, kRead, kDecide, kSign, kJson, kHmac, kTotal, kStages };
constexpr const char* kStageName[kStages] = {"parse", "read", "decide", "sign", "json", "hmac", "total"};

double PctUs(const std::vector<std::uint64_t>& sorted, double q) {
    const std::size_t i =
        static_cast<std::size_t>(std::llround(q * static_cast<double>(sorted.size() - 1)));
    return static_cast<double>(sorted[i]) / 1000.0;
}

// CPU model from the system (/proc/cpuinfo, "model name"), not typed by
// hand: the bench numbers hold for that machine. Outside the measurement.
std::string CpuModel() {
    std::ifstream in("/proc/cpuinfo");
    std::string line;
    while (std::getline(in, line)) {
        if (line.compare(0, 10, "model name") != 0) continue;
        const std::size_t c = line.find(':');
        if (c == std::string::npos) break;
        std::size_t b = c + 1;
        while (b < line.size() && (line[b] == ' ' || line[b] == '\t')) ++b;
        if (b < line.size()) return line.substr(b);
        break;
    }
    return "unknown (no \"model name\" in /proc/cpuinfo)";
}

}  // namespace

int main() {
    std::printf("cpu: %s\n", CpuModel().c_str());
    std::printf("pm_bench - offline tick-to-trade chain, network excluded (parse -> read -> decide -> sign -> json -> hmac)\n");
    std::printf("signing backend: %s\n", polymarket::crypto::SignerBackend());

    // --- setup (not measured) -------------------------------------------------
    std::uint8_t key[32];
    std::string err;
    if (!pm::KeyFromHex(kKeyHex, key, kAddr, &err)) {
        std::printf("FAIL: key: %s\n", err.c_str());
        return 1;
    }
    const pm::Credentials creds{kApiKey, kSecret, kPassphrase};
    pm::ClobGateway gw("https://clob.polymarket.com", creds, kAddr);
    gw.set_dry_run(true);
    if (!gw.CheckKey(key, &err)) {
        std::printf("FAIL: CheckKey: %s\n", err.c_str());
        return 1;
    }
    const pm::Eip712Constants& consts = pm::ConstantsFor(pm::Exchange::CtfExchange);
    if (!consts.ok) {
        std::printf("FAIL: EIP-712 constants: %s\n", consts.error);
        return 1;
    }

    pm::MarketFeed feed(kAsset, "ws://127.0.0.1:1/");   // never started
    const std::string snap = Snapshot();
    feed.InjectText(snap.data(), snap.size());
    pm::PmBook book{};
    if (!feed.Book(&book) || !book.valid) {
        std::printf("FAIL: snapshot not applied\n");
        return 1;
    }

    // Reused Order and buffers: capacities taken here, once. It buys the
    // outcome the feed is subscribed to.
    pm::Order order;
    order.maker = kAddr;
    order.signer = kAddr;
    order.token_id = kAsset;
    order.signature_type = pm::SignatureType::Eoa;
    order.salt.reserve(24);
    order.timestamp.reserve(24);
    order.maker_amount.reserve(24);
    order.taker_amount.reserve(24);
    pm::OrderResult res;
    std::string sig, body, ts_sec;
    sig.reserve(160);
    body.reserve(2048);
    ts_sec.reserve(24);
    pm::L2Headers l2;
    const pm::OrderOptions opts{};
    char frame[2048];

    std::uint64_t seq = kSeq0;
    std::uint64_t salt = kSaltBase;
    std::uint64_t failures = 0;

    // One iteration of the chain. t[0..6]: timestamps between stages.
    // a[0..6]: allocation counter at the same points.
    const auto run_once = [&](std::uint64_t t[7], std::uint64_t a[7]) {
        // --- not measured: the frame that "arrives from the network" ---------
        ++seq;
        const ChangeSpec& c = kCycle[(seq - kSeq0 - 1) % kCycleLen];   // first change = kCycle[0]
        const std::uint64_t wall_ms = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
        const std::size_t len = ComposeChange(frame, sizeof(frame), c, seq, wall_ms);

        a[0] = Allocs(); t[0] = NowNs();
        feed.InjectText(frame, len);                                       // [parse]
        a[1] = Allocs(); t[1] = NowNs();
        const bool got = feed.Book(&book);                                 // [read]
        a[2] = Allocs(); t[2] = NowNs();
        const bool decided = got && Decide(book, ++salt, wall_ms, &order); // [decide]
        a[3] = Allocs(); t[3] = NowNs();
        pm::SignOrder(order, consts, key, &res);                           // [sign]
        const bool signed_ok = decided && res.ok && pm::SignatureHex(res, &sig);
        a[4] = Allocs(); t[4] = NowNs();
        body.clear();                                                      // [json]
        const bool json_ok = signed_ok && pm::AppendOrderEnvelope(order, sig, creds.api_key, opts, &body, &err);
        a[5] = Allocs(); t[5] = NowNs();
        AssignU64(&ts_sec, wall_ms / 1000);                                // [hmac]
        const bool hmac_ok = json_ok && pm::BuildL2Headers(creds, kAddr, "POST", pm::kPathPostOrder,
                                                           body, ts_sec, &l2, &err);
        a[6] = Allocs(); t[6] = NowNs();
        if (!hmac_ok) ++failures;
    };

    std::uint64_t t[7], a[7];

    // --- warmup: constants, secp256k1 context, caches, capacities -----------
    constexpr int kWarmup = 1000;
    const std::uint64_t w0 = NowNs();
    for (int i = 0; i < kWarmup; ++i) run_once(t, a);
    const double per_iter_ns = static_cast<double>(NowNs() - w0) / kWarmup;
    if (failures != 0) {
        std::printf("FAIL: %llu errors in warmup (last: %s)\n",
                    static_cast<unsigned long long>(failures), err.c_str());
        return 1;
    }

    // At least 10'000 iterations; more as long as the run stays under ~4 s.
    const std::size_t n = static_cast<std::size_t>(
        std::clamp(4e9 / std::max(per_iter_ns, 1.0), 10'000.0, 200'000.0));
    std::vector<std::uint64_t> samples[kStages];
    std::uint64_t alloc_sum[kStages] = {};
    for (auto& v : samples) v.resize(n);   // no growth inside the loop

    // Cost of one clock read, to put the smallest numbers in context.
    std::uint64_t clk_min = ~0ULL;
    for (int i = 0; i < 1000; ++i) {
        const std::uint64_t x = NowNs(), y = NowNs();
        clk_min = std::min(clk_min, y - x);
    }

    // --- measurement: no logs and no printf in here ---------------------------
    const std::uint64_t allocs_before = Allocs();
    const std::uint64_t m0 = NowNs();
    for (std::size_t i = 0; i < n; ++i) {
        run_once(t, a);
        for (int s = 0; s < kTotal; ++s) {
            samples[s][i] = t[s + 1] - t[s];
            alloc_sum[s] += a[s + 1] - a[s];
        }
        samples[kTotal][i] = t[6] - t[0];
        alloc_sum[kTotal] += a[6] - a[0];
    }
    const double wall_s = static_cast<double>(NowNs() - m0) / 1e9;
    const std::uint64_t loop_allocs = Allocs() - allocs_before;

    // --- sanity checks (not measured) -----------------------------------------
    const auto& st = feed.stats();
    pm::PmBook last{};
    feed.Book(&last);
    // The same order sent through the gateway in dry-run must produce the
    // same body: the bench chain is the real path, not a copy.
    const pm::ClobResult dry = gw.PlaceOrder(order, pm::Exchange::CtfExchange, key);
    const bool same_body = dry.request_body == body;
    const std::uint64_t applied = st.price_changes.load();
    const bool feed_clean = st.parse_errors.load() == 0 && st.gaps.load() == 0 &&
                            st.resyncs.load() == 0 && st.top_mismatches.load() == 0 &&
                            st.duplicates.load() == 0 && applied == kWarmup + n;
    const bool ok = failures == 0 && res.ok && !body.empty() && last.valid && feed_clean && same_body &&
                    !l2.signature.empty();

    // --- report ---------------------------------------------------------------
    std::printf("iterations: %zu measured (+%d warmup), %.2f s, %.0f iter/s\n", n, kWarmup, wall_s,
                static_cast<double>(n) / wall_s);
    std::printf("clock: steady_clock, min cost per read %llu ns\n\n",
                static_cast<unsigned long long>(clk_min));
    std::printf("%-8s %10s %10s %10s %10s %12s\n", "stage", "p50 us", "p90 us", "p99 us", "max us",
                "alloc/iter");
    for (int s = 0; s < kStages; ++s) {
        std::vector<std::uint64_t>& v = samples[s];
        std::sort(v.begin(), v.end());
        std::printf("%-8s %10.3f %10.3f %10.3f %10.3f %12.2f\n", kStageName[s], PctUs(v, 0.50),
                    PctUs(v, 0.90), PctUs(v, 0.99), static_cast<double>(v.back()) / 1000.0,
                    static_cast<double>(alloc_sum[s]) / static_cast<double>(n));
    }
    std::printf("\nsanity checks:\n");
    std::printf("  last OrderResult.ok=%d  body=%zu bytes  l2.signature=%s\n", res.ok, body.size(),
                l2.signature.empty() ? "EMPTY" : "ok");
    std::printf("  feed: %llu changes applied, parse_errors=%llu gaps=%llu resyncs=%llu "
                "top_mismatches=%llu duplicates=%llu, book valid=%d\n",
                static_cast<unsigned long long>(applied),
                static_cast<unsigned long long>(st.parse_errors.load()),
                static_cast<unsigned long long>(st.gaps.load()),
                static_cast<unsigned long long>(st.resyncs.load()),
                static_cast<unsigned long long>(st.top_mismatches.load()),
                static_cast<unsigned long long>(st.duplicates.load()), last.valid);
    std::printf("  chain body == ClobGateway::PlaceOrder body (dry-run): %s\n",
                same_body ? "yes" : "NO");
    std::printf("  final salt %s <= 2^53-1: %s\n", order.salt.c_str(),
                salt <= kMaxSafeInteger ? "yes" : "NO");
    std::printf("  allocations in the loop: %llu (%.2f/iter; zero in parse/read/decide/json, "
                "the rest is inside crypto and auth)\n",
                static_cast<unsigned long long>(loop_allocs),
                static_cast<double>(loop_allocs) / static_cast<double>(n));
    const bool hot_zero = alloc_sum[kParse] == 0 && alloc_sum[kRead] == 0 && alloc_sum[kDecide] == 0 &&
                          alloc_sum[kJson] == 0;
    if (!ok || !hot_zero || salt > kMaxSafeInteger) {
        std::printf("FAIL: sanity check failed%s\n",
                    hot_zero ? "" : " (allocations in parse/read/decide/json)");
        return 1;
    }
    std::printf("ALL OK\n");
    return 0;
}
